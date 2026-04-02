"""Audit-oriented vulnerability triage tools."""

from __future__ import annotations

from typing import Annotated

from .analysis_helpers import (
    classify_profile,
    collect_function_profile,
    iter_function_starts,
    resolve_function_start,
    summarize_length_hints,
    summarize_memory_call_risks,
)
from .rpc import tool
from .sync import idasync, tool_timeout


_SOURCE_APIS = {
    "recv",
    "read",
    "fread",
    "gets",
    "fgets",
    "scanf",
    "sscanf",
    "readfile",
    "getenv",
}


def _source_hits(profile: dict) -> list[str]:
    imports = [str(item).lower() for item in profile.get("import_names", [])]
    return [name for name in imports if name.split("@", 1)[0] in _SOURCE_APIS]


@tool
@idasync
@tool_timeout(180.0)
def find_taint_sources_and_sinks(
    max_functions: Annotated[int, "Maximum non-library functions to inspect"] = 180,
) -> dict:
    """Find functions that appear to bridge user-controlled input APIs into
    dangerous memory or formatting sinks. This is an evidence-backed initial
    triage pass, not a substitute for full data-flow analysis."""

    max_functions = max(1, min(max_functions, 1000))
    results = []
    for ea in iter_function_starts(max_functions=max_functions):
        profile = collect_function_profile(ea)
        sources = _source_hits(profile)
        sinks = summarize_memory_call_risks(profile)
        if not sources and not sinks:
            continue
        if not sources or not sinks:
            continue
        results.append(
            {
                "addr": profile["addr"],
                "name": profile["name"],
                "sources": sources,
                "sinks": sinks,
                "strings": profile["strings"][:6],
            }
        )
    return {"candidates": results[:40]}


@tool
@idasync
@tool_timeout(120.0)
def trace_user_controlled_length(
    func: Annotated[str, "Function address or name to inspect for length propagation hints"],
) -> dict:
    """Summarize length-sensitive calls inside one function and highlight where
    user-controlled sizes might reach memory operations. The tool returns hints
    and evidence rather than a definitive exploitability verdict."""

    ea, err = resolve_function_start(func)
    if err:
        return {"func": func, "hints": [], "error": err}
    profile = collect_function_profile(ea)
    return {
        "addr": profile["addr"],
        "name": profile["name"],
        "source_hits": _source_hits(profile),
        "length_hints": summarize_length_hints(profile),
        "risk_sinks": summarize_memory_call_risks(profile),
    }


@tool
@idasync
@tool_timeout(180.0)
def find_memory_corruption_candidates(
    max_functions: Annotated[int, "Maximum non-library functions to inspect"] = 180,
) -> dict:
    """Find functions that call dangerous memory or formatting APIs with weak
    surrounding evidence. This is intentionally tuned as a broad initial sieve
    for later manual audit."""

    max_functions = max(1, min(max_functions, 1000))
    results = []
    for ea in iter_function_starts(max_functions=max_functions):
        profile = collect_function_profile(ea)
        sinks = summarize_memory_call_risks(profile)
        if not sinks:
            continue
        role = classify_profile(profile, roles=["config_loader", "network", "decoder"])
        results.append(
            {
                "addr": profile["addr"],
                "name": profile["name"],
                "risk_sinks": sinks,
                "role_hint": role["primary_role"],
                "strings": profile["strings"][:4],
            }
        )
    results.sort(key=lambda item: len(item["risk_sinks"]), reverse=True)
    return {"candidates": results[:60]}


@tool
@idasync
@tool_timeout(120.0)
def generate_fuzz_entrypoints(
    max_candidates: Annotated[int, "Maximum harness entrypoints to draft"] = 10,
) -> dict:
    """Generate compact fuzz harness candidates from parser-like and input-heavy
    functions. The output is only a draft, but it gives you a quick starting
    point for coverage-guided testing."""

    candidates = []
    for ea in iter_function_starts(max_functions=150):
        profile = collect_function_profile(ea)
        sources = _source_hits(profile)
        role = classify_profile(profile, roles=["config_loader", "network", "decoder"])
        name_lower = profile["name"].lower()
        if not sources and not any(tag in name_lower for tag in ["parse", "load", "decode", "handle"]):
            continue
        harness = [
            f"// Candidate harness for {profile['name']} @ {profile['addr']}",
            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {",
            f"    // TODO: adapt arguments and call {role['suggested_name']}",
            "    (void)data;",
            "    (void)size;",
            "    return 0;",
            "}",
        ]
        candidates.append(
            {
                "addr": profile["addr"],
                "name": profile["name"],
                "sources": sources,
                "role_hint": role["primary_role"],
                "harness": "\n".join(harness),
            }
        )
        if len(candidates) >= max_candidates:
            break
    return {"entrypoints": candidates}
