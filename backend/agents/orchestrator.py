import hashlib
import json
import os
import time
from typing import Any
from dotenv import load_dotenv
import networkx as nx
import requests

from backend.core.hybrid_lookup import hybrid_lookup
from backend.core.tools import get_blast_radius, get_node_context
from backend.agents.prompts import (
    INVESTIGATOR_SYSTEM_PROMPT,
    REPORTER_SYSTEM_PROMPT,
    TRIAGE_SYSTEM_PROMPT,
)

load_dotenv()

_QUERY_CACHE: dict[str, dict[str, Any]] = {}
REQUEST_TIMEOUT_SEC = float(os.getenv("LLM_REQUEST_TIMEOUT_SEC", "6.0"))
PIPELINE_DEADLINE_SEC = float(os.getenv("PIPELINE_DEADLINE_SEC", "22.0"))

AGENT_TOOLS_SPEC = [
    {
        "type": "function",
        "function": {
            "name": "get_node_context",
            "description": "Fetch metadata along with incoming and outgoing causal neighbors for a specific node_id in the incident graph.",
            "parameters": {
                "type": "object",
                "properties": {
                    "node_id": {
                        "type": "string",
                        "description": "Exact node ID from the graph (commit, folder/file, service, api, database, cache, worker, etc.).",
                    }
                },
                "required": ["node_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_blast_radius",
            "description": "Compute reachable downstream impacted nodes and impacted teams starting from start_node in the incident graph.",
            "parameters": {
                "type": "object",
                "properties": {
                    "start_node": {
                        "type": "string",
                        "description": "Starting node ID to compute downstream blast radius from.",
                    }
                },
                "required": ["start_node"],
            },
        },
    },
]

TOOL_TOOLKIT_INSTRUCTION = (
    "\n\nYou have access to graph investigation tools:\n"
    "- get_node_context(node_id): inspect node attributes, incoming dependencies, and outgoing dependencies.\n"
    "- get_blast_radius(start_node): inspect downstream impacted nodes and impacted teams.\n"
    "Decide on your own which tools and nodes to inspect to investigate thoroughly. "
    "When you are ready to conclude, return your final answer strictly as a valid JSON object."
)

ENTITY_EXTRACTION_SYSTEM_PROMPT = (
    "You are a precision incident graph extractor. Given postmortem notes or runbook text, "
    "extract only concrete technical entities (commits, files, services, APIs, databases, caches, workers) "
    "and directed causal edges ('source' causes/impacts 'target'). Return strictly valid JSON with keys: "
    "'nodes' (list of {id, type, owner, title, description, incident_queries}) and "
    "'edges' (list of {source, target, relation})."
)


def _is_rate_limit_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    resp = getattr(exc, "response", None)
    status_code = getattr(resp, "status_code", None)
    return status_code == 429 or "429" in msg or "rate limit" in msg or "too many requests" in msg


def _remaining_budget(deadline_ts: float | None) -> float:
    if deadline_ts is None:
        return REQUEST_TIMEOUT_SEC
    return max(0.0, deadline_ts - time.perf_counter())


def _effective_timeout(deadline_ts: float | None) -> float | None:
    if deadline_ts is None:
        return REQUEST_TIMEOUT_SEC
    rem = _remaining_budget(deadline_ts)
    if rem < 1.0:
        return None
    return min(REQUEST_TIMEOUT_SEC, rem)


def _execute_graph_tool(tool_name: str, arguments: dict[str, Any], graph: nx.DiGraph) -> dict[str, Any]:
    if tool_name == "get_node_context":
        node_id = str(arguments.get("node_id", "")).strip()
        return get_node_context(node_id, graph)
    if tool_name == "get_blast_radius":
        start_node = str(arguments.get("start_node", "")).strip()
        return get_blast_radius(start_node, graph)
    return {"error": f"Unknown tool: {tool_name}"}


def _extract_json(raw_text: str) -> dict[str, Any] | None:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        lines = [ln for ln in lines if not ln.strip().startswith("```")]
        text = "\n".join(lines).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                return None
        return None


def _call_groq(system_prompt: str, user_prompt: str, api_key: str, timeout_sec: float | None = None) -> str:
    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    eff_timeout = REQUEST_TIMEOUT_SEC if timeout_sec is None else timeout_sec
    resp = requests.post(url, headers=headers, json=payload, timeout=eff_timeout)
    resp.raise_for_status()
    data = resp.json()
    return data["choices"][0]["message"]["content"]


def _call_groq_messages(
    messages: list[dict[str, Any]],
    api_key: str,
    use_tools: bool = True,
    timeout_sec: float | None = None,
) -> dict[str, Any]:
    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload: dict[str, Any] = {
        "model": os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
        "temperature": 0.1,
        "messages": messages,
    }
    if use_tools:
        payload["tools"] = AGENT_TOOLS_SPEC
        payload["tool_choice"] = "auto"
    else:
        payload["response_format"] = {"type": "json_object"}

    eff_timeout = REQUEST_TIMEOUT_SEC if timeout_sec is None else timeout_sec
    resp = requests.post(url, headers=headers, json=payload, timeout=eff_timeout)
    resp.raise_for_status()
    data = resp.json()
    return data["choices"][0]["message"]


def _call_gemini(system_prompt: str, user_prompt: str, api_key: str, timeout_sec: float | None = None) -> str:
    model = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }
    eff_timeout = REQUEST_TIMEOUT_SEC if timeout_sec is None else timeout_sec
    resp = requests.post(url, json=payload, timeout=eff_timeout)
    resp.raise_for_status()
    data = resp.json()
    candidates = data.get("candidates", [])
    parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
    return parts[0].get("text", "") if parts else ""


def _call_openai(system_prompt: str, user_prompt: str, api_key: str, timeout_sec: float | None = None) -> str:
    url = "https://api.openai.com/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": os.getenv("OPENAI_MODEL", "gpt-oss-20b"),
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    eff_timeout = REQUEST_TIMEOUT_SEC if timeout_sec is None else timeout_sec
    resp = requests.post(url, headers=headers, json=payload, timeout=eff_timeout)
    resp.raise_for_status()
    data = resp.json()
    return data["choices"][0]["message"]["content"]


def _invoke_llm_with_failover(
    system_prompt: str,
    user_prompt: str,
    deadline_ts: float | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Try Groq first, then Gemini, then OpenAI; return (parsed_json, provider_used) or (None, None)."""
    groq_key = os.getenv("GROQ_API_KEY", "").strip()
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()

    if groq_key and not groq_key.startswith("your_"):
        t_groq = _effective_timeout(deadline_ts)
        if t_groq is None:
            return None, None
        try:
            raw = _call_groq(system_prompt, user_prompt, groq_key, timeout_sec=t_groq)
            parsed = _extract_json(raw)
            if parsed is not None:
                return parsed, "groq"
        except Exception as e:
            if _is_rate_limit_error(e):
                print("GROQ RATE LIMITED (429) -> fast failover")
            else:
                print("GROQ ERROR:", e)

    if gemini_key and not gemini_key.startswith("your_"):
        t_gem = _effective_timeout(deadline_ts)
        if t_gem is None:
            return None, None
        try:
            raw = _call_gemini(system_prompt, user_prompt, gemini_key, timeout_sec=t_gem)
            parsed = _extract_json(raw)
            if parsed is not None:
                return parsed, "gemini"
        except Exception as e:
            if _is_rate_limit_error(e):
                print("GEMINI RATE LIMITED (429) -> fast failover")
            else:
                print("GEMINI ERROR:", e)

    if openai_key and not openai_key.startswith("your_"):
        t_oai = _effective_timeout(deadline_ts)
        if t_oai is None:
            return None, None
        try:
            raw = _call_openai(system_prompt, user_prompt, openai_key, timeout_sec=t_oai)
            parsed = _extract_json(raw)
            if parsed is not None:
                return parsed, "openai"
        except Exception as e:
            if _is_rate_limit_error(e):
                print("OPENAI RATE LIMITED (429) -> fast failover")
            else:
                print("OPENAI ERROR:", e)

    return None, None


def extract_graph_from_text_with_llm(
    text: str,
    default_owner: str = "Platform Engineering",
    default_type: str = "incident_doc",
) -> dict[str, list[dict[str, Any]]]:
    """Step 3 helper: extract structured nodes and edges using multi-provider failover."""
    snippet = (text or "").strip()[:3500]
    if not snippet:
        return {"nodes": [], "edges": []}

    user_prompt = json.dumps({
        "default_owner": default_owner,
        "default_type": default_type,
        "text": snippet,
    })
    parsed, _provider = _invoke_llm_with_failover(ENTITY_EXTRACTION_SYSTEM_PROMPT, user_prompt)
    if not isinstance(parsed, dict):
        return {"nodes": [], "edges": []}

    nodes = parsed.get("nodes") if isinstance(parsed.get("nodes"), list) else []
    edges = parsed.get("edges") if isinstance(parsed.get("edges"), list) else []
    clean_nodes = [n for n in nodes if isinstance(n, dict) and n.get("id")]
    clean_edges = [e for e in edges if isinstance(e, dict) and e.get("source") and e.get("target")]
    return {"nodes": clean_nodes, "edges": clean_edges}


def _build_grounding_verification(
    graph: nx.DiGraph,
    anchor_node: str | None,
    culprit_node: str | None,
    chain: list[str],
    tools_invoked: list[dict[str, Any]],
) -> dict[str, Any]:
    """Step 4 helper: verify claimed culprit/chain nodes against live graph & tool calls."""
    evidence_nodes: list[str] = []

    def _add_if_in_graph(candidate: Any) -> None:
        nid = str(candidate or "").strip()
        if nid and graph.has_node(nid) and nid not in evidence_nodes:
            evidence_nodes.append(nid)

    _add_if_in_graph(anchor_node)
    _add_if_in_graph(culprit_node)
    for n in chain or []:
        _add_if_in_graph(n)

    tool_verified_nodes: list[str] = []
    for item in tools_invoked or []:
        if not isinstance(item, dict):
            continue
        args = item.get("arguments") or {}
        if isinstance(args, dict):
            for key in ("node_id", "start_node"):
                nid = str(args.get(key) or "").strip()
                if nid and graph.has_node(nid) and nid not in tool_verified_nodes:
                    tool_verified_nodes.append(nid)

    culprit_exists = bool(culprit_node and graph.has_node(str(culprit_node)))
    has_tools = len(tool_verified_nodes) > 0

    if culprit_exists and has_tools and len(evidence_nodes) >= 1:
        status = "GROUNDED_IN_GRAPH"
    elif culprit_exists or len(evidence_nodes) >= 1:
        status = "PARTIAL_GRAPH_GROUNDING"
    else:
        status = "INFERRED_FALLBACK"

    return {
        "verification_status": status,
        "evidence_nodes": evidence_nodes,
        "tool_verified_nodes": tool_verified_nodes,
        "culprit_verified_in_graph": culprit_exists,
    }


def _run_agent_with_tools(
    system_prompt: str,
    user_prompt: str,
    graph: nx.DiGraph,
    max_tool_steps: int = 2,
    deadline_ts: float | None = None,
) -> tuple[dict[str, Any] | None, str | None, list[dict[str, Any]]]:
    """Let the LLM autonomously call graph tools before returning final JSON, with failover."""
    tool_trace: list[dict[str, Any]] = []
    groq_key = os.getenv("GROQ_API_KEY", "").strip()

    if groq_key and not groq_key.startswith("your_") and _remaining_budget(deadline_ts) >= 1.5:
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt + TOOL_TOOLKIT_INSTRUCTION},
            {"role": "user", "content": user_prompt},
        ]
        try:
            for _ in range(max_tool_steps):
                t_step = _effective_timeout(deadline_ts)
                if t_step is None:
                    break
                msg = _call_groq_messages(messages, groq_key, use_tools=True, timeout_sec=t_step)
                tool_calls = msg.get("tool_calls") or []
                if not tool_calls:
                    content = msg.get("content") or ""
                    parsed = _extract_json(content)
                    if parsed is not None:
                        return parsed, "groq", tool_trace
                    break

                messages.append({
                    "role": "assistant",
                    "content": msg.get("content") or "",
                    "tool_calls": tool_calls,
                })

                for tc in tool_calls:
                    fn = tc.get("function", {})
                    fn_name = fn.get("name", "")
                    raw_args = fn.get("arguments", "{}")
                    try:
                        parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
                    except json.JSONDecodeError:
                        parsed_args = {}

                    tool_output = _execute_graph_tool(fn_name, parsed_args, graph)
                    tool_trace.append({
                        "tool": fn_name,
                        "arguments": parsed_args,
                        "result": tool_output,
                    })
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.get("id", ""),
                        "content": json.dumps(tool_output),
                    })

            t_final = _effective_timeout(deadline_ts)
            if t_final is not None:
                messages.append({
                    "role": "user",
                    "content": "Now provide your final response strictly as a valid JSON object based on your tool findings.",
                })
                final_msg = _call_groq_messages(messages, groq_key, use_tools=False, timeout_sec=t_final)
                final_parsed = _extract_json(final_msg.get("content") or "")
                if final_parsed is not None:
                    return final_parsed, "groq", tool_trace
        except Exception as e:
            if _is_rate_limit_error(e):
                print("AGENT TOOL LOOP RATE LIMITED (429) -> fast fallback")
            else:
                print("AGENT TOOL LOOP ERROR:", e)

    if _remaining_budget(deadline_ts) < 1.5:
        return None, None, tool_trace

    # Fallback to standard failover invocation if tool loop isn't used or fails
    parsed_fallback, provider_fallback = _invoke_llm_with_failover(
        system_prompt,
        user_prompt,
        deadline_ts=deadline_ts,
    )
    return parsed_fallback, provider_fallback, tool_trace


def _deterministic_report(lookup_res: dict[str, Any], blast: dict[str, Any]) -> dict[str, Any]:
    upstream = lookup_res.get("upstream_paths") or []
    downstream = lookup_res.get("downstream_paths") or []
    anchor = lookup_res.get("anchor_node")

    chain = upstream[0] if upstream else ([anchor] if anchor else [])
    if downstream and chain:
        for d_path in downstream:
            for node in d_path:
                if node not in chain:
                    chain.append(node)

    culprit = chain[0] if chain else (anchor or "UNKNOWN")
    teams = blast.get("impacted_teams") or []
    if not teams and lookup_res.get("node_details", {}).get("owner"):
        teams = [lookup_res["node_details"]["owner"]]

    return {
        "root_cause": f"Deterministic graph trace identified '{culprit}' as upstream origin linked to '{anchor}'.",
        "culprit_node": culprit,
        "affected_chain": chain,
        "impacted_teams": teams,
        "severity": "P1" if anchor else "P3",
        "recommended_fix": f"Inspect recent changes on '{culprit}' and verify dependent nodes along chain: {' -> '.join(chain)}.",
    }


def run_incident_pipeline(
    query: str,
    graph: nx.DiGraph,
    collection: Any,
    distance_threshold: float = 1.25,
) -> dict[str, Any]:
    deadline_ts = time.perf_counter() + PIPELINE_DEADLINE_SEC

    cache_key = hashlib.sha256(f"{query.strip().lower()}|{distance_threshold}".encode()).hexdigest()
    if cache_key in _QUERY_CACHE:
        cached = dict(_QUERY_CACHE[cache_key])
        cached["cached"] = True
        return cached

    lookup_res = hybrid_lookup(query, graph, collection, distance_threshold=distance_threshold)
    anchor_node = lookup_res.get("anchor_node")

    # Agent 1: Triage & Early-Exit Guard
    triage_input = json.dumps({
        "query": query,
        "anchor_node": anchor_node,
        "distance": lookup_res.get("distance"),
        "is_weak": lookup_res.get("is_weak"),
        "reason": lookup_res.get("reason"),
    })
    triage_llm, triage_provider = _invoke_llm_with_failover(
        TRIAGE_SYSTEM_PROMPT,
        triage_input,
        deadline_ts=deadline_ts,
    )

    if lookup_res.get("is_weak"):
        triage_result = triage_llm or {
            "triage_status": "WEAK_MATCH_EXIT",
            "summary": lookup_res.get("reason", "Low confidence match; skipping deep graph agents."),
            "confidence_note": f"Distance={lookup_res.get('distance')} > threshold={distance_threshold}",
        }
        triage_result["triage_status"] = "WEAK_MATCH_EXIT"

        output = {
            "query": query,
            "early_exit": True,
            "agents_executed": ["Agent 1: Triage"],
            "llm_providers_used": [p for p in [triage_provider] if p],
            "fallback_mode": "early_exit_guard",
            "lookup": lookup_res,
            "triage": triage_result,
            "investigation": None,
            "report": None,
            "cached": False,
        }
        _QUERY_CACHE[cache_key] = dict(output)
        return output

    triage_result = triage_llm or {
        "triage_status": "PROCEED",
        "summary": f"Matched anchor '{anchor_node}' with distance {lookup_res.get('distance')}.",
        "confidence_note": "Deterministic triage fallback used.",
    }

    # Gather graph context & blast radius for Agent 2 & Agent 3
    anchor_ctx = get_node_context(anchor_node, graph) if anchor_node else {}
    upstream_paths = lookup_res.get("upstream_paths") or []
    culprit_candidate = upstream_paths[0][0] if upstream_paths and upstream_paths[0] else anchor_node
    blast = get_blast_radius(culprit_candidate, graph) if culprit_candidate else {
        "impacted_nodes": [],
        "impacted_teams": [],
        "impact_count": 0,
    }

    # Agent 2: Causal Investigator (autonomous tool calling)
    investigator_input = json.dumps({
        "query": query,
        "lookup": lookup_res,
        "anchor_context": anchor_ctx,
        "blast_radius": blast,
    })
    inv_llm, inv_provider, inv_tool_trace = _run_agent_with_tools(
        INVESTIGATOR_SYSTEM_PROMPT,
        investigator_input,
        graph=graph,
        max_tool_steps=2,
        deadline_ts=deadline_ts,
    )
    inv_result = inv_llm or {
        "culprit_node": culprit_candidate or "UNKNOWN",
        "causal_chain": upstream_paths[0] if upstream_paths else ([anchor_node] if anchor_node else []),
        "propagation_summary": "Deterministic causal fallback derived from upstream path traversal.",
    }
    if inv_tool_trace:
        inv_result["tools_invoked"] = inv_tool_trace

    inv_grounding = _build_grounding_verification(
        graph=graph,
        anchor_node=anchor_node,
        culprit_node=inv_result.get("culprit_node"),
        chain=inv_result.get("causal_chain") or [],
        tools_invoked=inv_tool_trace,
    )
    inv_result["verification_status"] = inv_grounding["verification_status"]
    inv_result["evidence_nodes"] = inv_grounding["evidence_nodes"]

    # Agent 3: Remediation Reporter (autonomous tool calling)
    reporter_input = json.dumps({
        "query": query,
        "triage": triage_result,
        "investigation": inv_result,
        "blast_radius": blast,
    })
    rep_llm, rep_provider, rep_tool_trace = _run_agent_with_tools(
        REPORTER_SYSTEM_PROMPT,
        reporter_input,
        graph=graph,
        max_tool_steps=2,
        deadline_ts=deadline_ts,
    )
    rep_result = rep_llm or _deterministic_report(lookup_res, blast)
    if rep_tool_trace:
        rep_result["tools_invoked"] = rep_tool_trace

    all_tools_used = list(inv_tool_trace or []) + list(rep_tool_trace or [])
    rep_grounding = _build_grounding_verification(
        graph=graph,
        anchor_node=anchor_node,
        culprit_node=rep_result.get("culprit_node") or inv_result.get("culprit_node"),
        chain=rep_result.get("affected_chain") or inv_result.get("causal_chain") or [],
        tools_invoked=all_tools_used,
    )
    rep_result["verification_status"] = rep_grounding["verification_status"]
    rep_result["evidence_nodes"] = rep_grounding["evidence_nodes"]

    providers_used = [p for p in [triage_provider, inv_provider, rep_provider] if p]
    fallback_mode = "llm_full" if len(providers_used) == 3 else (
        "partial_llm_fallback" if providers_used else "deterministic_graph_fallback"
    )

    output = {
        "query": query,
        "early_exit": False,
        "agents_executed": ["Agent 1: Triage", "Agent 2: Causal Investigator", "Agent 3: Remediation Reporter"],
        "llm_providers_used": providers_used,
        "fallback_mode": fallback_mode,
        "lookup": lookup_res,
        "triage": triage_result,
        "investigation": inv_result,
        "report": rep_result,
        "cached": False,
    }
    _QUERY_CACHE[cache_key] = dict(output)
    return output