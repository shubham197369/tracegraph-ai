from dataclasses import dataclass, field
import json
from typing import Any, Callable
import networkx as nx


@dataclass
class AgentState:
    """Shared episodic & semantic state across a single incident trace."""

    trace_id: str
    query: str
    anchor_node: str | None
    hypotheses: list[dict[str, Any]] = field(default_factory=list)
    tool_history: list[dict[str, Any]] = field(default_factory=list)
    visited_nodes: list[str] = field(default_factory=list)
    verified_edges: list[dict[str, str]] = field(default_factory=list)
    critic_notes: list[str] = field(default_factory=list)
    step: int = 0
    max_steps: int = 4

    def record_tool_call(self, tool_name: str, arguments: dict[str, Any], result: dict[str, Any]) -> None:
        self.step += 1
        self.tool_history.append({
            "step": self.step,
            "tool": tool_name,
            "arguments": arguments,
            "result": result,
        })
        for key in ("node_id", "start_node", "node"):
            val = str(arguments.get(key) or "").strip()
            if val and val not in self.visited_nodes:
                self.visited_nodes.append(val)

    def has_already_called(self, tool_name: str, arguments: dict[str, Any]) -> bool:
        canonical = json.dumps({"tool": tool_name, "args": arguments}, sort_keys=True)
        for item in self.tool_history:
            prev = json.dumps(
                {"tool": item.get("tool"), "args": item.get("arguments") or {}},
                sort_keys=True,
            )
            if prev == canonical:
                return True
        return False

    def to_summary(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "steps_taken": self.step,
            "max_steps": self.max_steps,
            "visited_nodes": self.visited_nodes,
            "verified_edges": self.verified_edges,
            "hypotheses": self.hypotheses,
            "critic_notes": self.critic_notes,
        }


def verify_and_critique_finding(
    graph: nx.DiGraph,
    state: AgentState,
    culprit_node: str | None,
    causal_chain: list[str],
) -> dict[str, Any]:
    """
    Deterministic + graph-backed Critic: checks node existence, edge continuity,
    and tool inspection evidence; returns critique feedback if re-investigation is needed.
    """
    clean_chain = [str(n).strip() for n in (causal_chain or []) if str(n).strip()]
    culprit = str(culprit_node or "").strip() or (clean_chain[0] if clean_chain else "")

    evidence_nodes: list[str] = []
    for nid in ([state.anchor_node, culprit] + clean_chain):
        if nid and graph.has_node(nid) and nid not in evidence_nodes:
            evidence_nodes.append(nid)

    broken_links: list[str] = []
    confirmed_edges: list[dict[str, str]] = []
    for idx in range(len(clean_chain) - 1):
        u, v = clean_chain[idx], clean_chain[idx + 1]
        if graph.has_node(u) and graph.has_node(v) and graph.has_edge(u, v):
            rel = str(graph.edges[u, v].get("relation") or "CAUSES")
            confirmed_edges.append({"source": u, "target": v, "relation": rel})
        else:
            broken_links.append(f"{u} -> {v}")

    state.verified_edges = confirmed_edges

    culprit_in_graph = bool(culprit and graph.has_node(culprit))
    inspected_via_tools = len(state.visited_nodes) > 0
    chain_coherent = len(clean_chain) <= 1 or len(broken_links) == 0

    issues: list[str] = []
    if not culprit_in_graph:
        issues.append(f"Claimed culprit '{culprit}' is not present in the live graph.")
    if not inspected_via_tools:
        issues.append("No graph tool calls were executed to inspect node context or blast radius.")
    if broken_links:
        issues.append(f"Unverified chain edges: {', '.join(broken_links)}.")

    if culprit_in_graph and inspected_via_tools and chain_coherent and len(evidence_nodes) >= 1:
        status = "GROUNDED_IN_GRAPH"
    elif culprit_in_graph or len(evidence_nodes) >= 1:
        status = "PARTIAL_GRAPH_GROUNDING"
    else:
        status = "INFERRED_FALLBACK"

    should_retry = status != "GROUNDED_IN_GRAPH" and state.step < state.max_steps
    if issues:
        state.critic_notes.extend(issues)

    suggested_nodes: list[str] = []
    if state.anchor_node and state.anchor_node not in state.visited_nodes and graph.has_node(state.anchor_node):
        suggested_nodes.append(state.anchor_node)
    if culprit and culprit not in state.visited_nodes and graph.has_node(culprit):
        suggested_nodes.append(culprit)
    for link in broken_links:
        src = link.split(" -> ")[0].strip()
        if src and src not in state.visited_nodes and graph.has_node(src):
            suggested_nodes.append(src)

    return {
        "verification_status": status,
        "evidence_nodes": evidence_nodes,
        "confirmed_edges": confirmed_edges,
        "broken_links": broken_links,
        "should_retry": should_retry,
        "suggested_nodes_to_inspect": suggested_nodes[:2],
        "issues": issues,
    }


def run_bounded_react_investigation(
    state: AgentState,
    system_prompt: str,
    base_user_prompt: str,
    graph: nx.DiGraph,
    execute_tool_fn: Callable[[str, dict[str, Any], nx.DiGraph], dict[str, Any]],
    call_messages_fn: Callable[[list[dict[str, Any]], bool], dict[str, Any]],
    fallback_invoke_fn: Callable[[str, str], tuple[dict[str, Any] | None, str | None]],
    tools_spec: list[dict[str, Any]],
    toolkit_instruction: str,
) -> tuple[dict[str, Any], str | None, dict[str, Any]]:
    """
    Runs a bounded ReAct loop with Critic self-verification and up to 1 re-investigation
    pass if claims are ungrounded and step budget remains.
    """
    provider_used: str | None = None
    final_parsed: dict[str, Any] | None = None

    for attempt in range(2):
        dynamic_context = {
            "base_input": json.loads(base_user_prompt) if base_user_prompt.strip().startswith("{") else base_user_prompt,
            "agent_state": state.to_summary(),
            "attempt": attempt + 1,
        }
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt + toolkit_instruction},
            {"role": "user", "content": json.dumps(dynamic_context)},
        ]

        try:
            while state.step < state.max_steps:
                msg = call_messages_fn(messages, True)
                provider_used = provider_used or "groq"
                tool_calls = msg.get("tool_calls") or []

                if not tool_calls:
                    content = msg.get("content") or ""
                    parsed = None
                    try:
                        parsed = json.loads(content)
                    except Exception:
                        pass
                    if isinstance(parsed, dict):
                        final_parsed = parsed
                    break

                messages.append({
                    "role": "assistant",
                    "content": msg.get("content") or "",
                    "tool_calls": tool_calls,
                })

                executed_any = False
                for tc in tool_calls:
                    if state.step >= state.max_steps:
                        break
                    fn = tc.get("function", {})
                    fn_name = str(fn.get("name") or "")
                    raw_args = fn.get("arguments", "{}")
                    try:
                        parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
                    except json.JSONDecodeError:
                        parsed_args = {}

                    if state.has_already_called(fn_name, parsed_args):
                        tool_output = {"skipped": "Duplicate tool call prevented by AgentState", "arguments": parsed_args}
                    else:
                        tool_output = execute_tool_fn(fn_name, parsed_args, graph)
                        state.record_tool_call(fn_name, parsed_args, tool_output)
                        executed_any = True

                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.get("id", ""),
                        "content": json.dumps(tool_output),
                    })

                if not executed_any:
                    break

            if final_parsed is None:
                messages.append({
                    "role": "user",
                    "content": "Synthesize your final investigation strictly as a valid JSON object using only verified state and tool outputs.",
                })
                synth_msg = call_messages_fn(messages, False)
                provider_used = provider_used or "groq"
                raw_synth = synth_msg.get("content") or ""
                try:
                    maybe_json = json.loads(raw_synth)
                    if isinstance(maybe_json, dict):
                        final_parsed = maybe_json
                except Exception:
                    final_parsed = None
        except Exception as exc:
            print("BOUNDED REACT LOOP ERROR:", exc)

        if final_parsed is None:
            fb_parsed, fb_provider = fallback_invoke_fn(system_prompt, base_user_prompt)
            if isinstance(fb_parsed, dict):
                final_parsed = fb_parsed
            provider_used = provider_used or fb_provider

        candidate_culprit = (final_parsed or {}).get("culprit_node")
        candidate_chain = (final_parsed or {}).get("causal_chain") or []
        critique = verify_and_critique_finding(graph, state, candidate_culprit, candidate_chain)

        if critique["should_retry"]:
            state.hypotheses.append({
                "attempt": attempt + 1,
                "culprit_node": candidate_culprit,
                "causal_chain": candidate_chain,
                "status": critique["verification_status"],
                "next_nodes": critique["suggested_nodes_to_inspect"],
            })
            final_parsed = None
            continue

        result_payload = dict(final_parsed or {})
        result_payload["verification_status"] = critique["verification_status"]
        result_payload["evidence_nodes"] = critique["evidence_nodes"]
        result_payload["confirmed_edges"] = critique["confirmed_edges"]
        result_payload["agent_state"] = state.to_summary()
        result_payload["tools_invoked"] = [
            {"tool": h["tool"], "arguments": h["arguments"], "result": h["result"]}
            for h in state.tool_history
        ]
        return result_payload, provider_used, critique

    fallback_out = dict(final_parsed or {})
    critique = verify_and_critique_finding(
        graph,
        state,
        fallback_out.get("culprit_node"),
        fallback_out.get("causal_chain") or [],
    )
    fallback_out["verification_status"] = critique["verification_status"]
    fallback_out["evidence_nodes"] = critique["evidence_nodes"]
    fallback_out["confirmed_edges"] = critique["confirmed_edges"]
    fallback_out["agent_state"] = state.to_summary()
    return fallback_out, provider_used, critique