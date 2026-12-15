import argparse
import json
import statistics
import time
from typing import Any
import requests

DEFAULT_GOLDEN_CASES: list[dict[str, Any]] = [
   {
        "name": "rate_limiter_429",
        "query": "rate_limiter returning HTTP 429 on burst traffic",
        "expected_anchor": "RateLimitGuard",
        "expect_tools": "True",
    },
    {
        "name": "auth_jwt_403",
        "query": "403 error on protected endpoints after token refresh",
        "expected_anchor": None,
        "expect_tools": False,
    },
    {
        "name": "db_connection_timeout",
        "query": "database connection pool exhausted under high concurrency",
        "expected_anchor": None,
        "expect_tools": False,
    },
    {
        "name": "unknown_noise_query",
        "query": "random coffee machine outage in office pantry",
        "expected_anchor": None,
        "expect_tools": False,
    },
]


def run_eval(
    api_base: str = "http://127.0.0.1:8000",
    threshold: float = 1.25,
    cases: list[dict[str, Any]] | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    test_cases = cases or DEFAULT_GOLDEN_CASES
    results: list[dict[str, Any]] = []
    latencies_ms: list[float] = []

    anchor_checks = 0
    anchor_hits = 0
    tool_checks = 0
    tool_hits = 0
    fallback_counts: dict[str, int] = {}
    grounding_counts: dict[str, int] = {}

    for case in test_cases:
        name = case.get("name", "unnamed_case")
        query = case["query"]
        expected_anchor = case.get("expected_anchor")
        expect_tools = bool(case.get("expect_tools", False))

        t0 = time.perf_counter()
        error_msg = None
        data: dict[str, Any] = {}

        try:
            resp = requests.post(
                f"{api_base.rstrip('/')}/analyze",
                json={"query": query, "distance_threshold": threshold},
                timeout=timeout,
            )
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            error_msg = str(exc)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        latencies_ms.append(elapsed_ms)

        lookup = data.get("lookup") or {}
        actual_anchor = lookup.get("anchor_node")
        inv = data.get("investigation") or {}
        rep = data.get("report") or {}
        inv_tools = inv.get("tools_invoked") or []
        rep_tools = rep.get("tools_invoked") or []
        total_tool_calls = len(inv_tools) + len(rep_tools)

        fallback_mode = str(data.get("fallback_mode") or ("error" if error_msg else "unknown"))
        fallback_counts[fallback_mode] = fallback_counts.get(fallback_mode, 0) + 1

        grounding_status = str(
            rep.get("verification_status")
            or inv.get("verification_status")
            or ("EARLY_EXIT" if data.get("early_exit") else "NONE")
        )
        grounding_counts[grounding_status] = grounding_counts.get(grounding_status, 0) + 1

        anchor_passed = None
        if expected_anchor is not None:
            anchor_checks += 1
            anchor_passed = actual_anchor == expected_anchor
            if anchor_passed:
                anchor_hits += 1

        tool_passed = None
        if expect_tools:
            tool_checks += 1
            tool_passed = total_tool_calls > 0
            if tool_passed:
                tool_hits += 1

        results.append({
            "name": name,
            "query": query,
            "trace_id": data.get("trace_id"),
            "latency_ms": elapsed_ms,
            "fallback_mode": fallback_mode,
            "early_exit": bool(data.get("early_exit", False)),
            "actual_anchor": actual_anchor,
            "expected_anchor": expected_anchor,
            "anchor_passed": anchor_passed,
            "tool_calls": total_tool_calls,
            "tool_passed": tool_passed,
            "grounding_status": grounding_status,
            "error": error_msg,
        })

    avg_ms = round(statistics.mean(latencies_ms), 2) if latencies_ms else 0.0
    p95_ms = (
        round(sorted(latencies_ms)[min(len(latencies_ms) - 1, int(0.95 * len(latencies_ms)))], 2)
        if latencies_ms
        else 0.0
    )

    summary = {
        "total_cases": len(results),
        "anchor_hit_rate": f"{anchor_hits}/{anchor_checks}" if anchor_checks else "N/A",
        "tool_invocation_rate": f"{tool_hits}/{tool_checks}" if tool_checks else "N/A",
        "avg_latency_ms": avg_ms,
        "p95_latency_ms": p95_ms,
        "fallback_distribution": fallback_counts,
        "grounding_distribution": grounding_counts,
        "results": results,
    }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="TraceGraph AI Golden Incident Eval Runner")
    parser.add_argument("--api-base", default="http://127.0.0.1:8000")
    parser.add_argument("--threshold", type=float, default=1.25)
    parser.add_argument("--cases-file", default="")
    parser.add_argument("--output-json", default="")
    args = parser.parse_args()

    custom_cases = None
    if args.cases_file:
        with open(args.cases_file, "r", encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, list):
                custom_cases = loaded

    report = run_eval(
        api_base=args.api_base,
        threshold=args.threshold,
        cases=custom_cases,
    )

    print("=== TRACEGRAPH AI EVAL SUMMARY ===")
    print(f"Total Cases          : {report['total_cases']}")
    print(f"Anchor Hit Rate      : {report['anchor_hit_rate']}")
    print(f"Tool Invocation Rate : {report['tool_invocation_rate']}")
    print(f"Avg / P95 Latency    : {report['avg_latency_ms']} ms / {report['p95_latency_ms']} ms")
    print(f"Fallback Modes       : {report['fallback_distribution']}")
    print(f"Grounding Status     : {report['grounding_distribution']}")

    for r in report["results"]:
        print(
            f" - [{r['name']}] trace={r['trace_id']} mode={r['fallback_mode']} "
            f"anchor={r['actual_anchor']} tools={r['tool_calls']} "
            f"grounding={r['grounding_status']} latency={r['latency_ms']}ms"
        )

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as out:
            json.dump(report, out, indent=2)
        print(f"Saved detailed eval report to {args.output_json}")


if __name__ == "__main__":
    main()