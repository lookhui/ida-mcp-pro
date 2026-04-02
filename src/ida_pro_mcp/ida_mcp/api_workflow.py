"""High-level workflow recovery tools."""

from __future__ import annotations

from collections import defaultdict
from typing import Annotated

from .analysis_helpers import (
    build_call_chain,
    classify_profile,
    collect_function_profile,
    find_entry_candidates,
    iter_function_starts,
    resolve_function_start,
)
from .rpc import tool
from .sync import IDAError, idasync, tool_timeout


_WORKFLOW_ROLES = ["entry", "dispatcher", "init", "config_loader", "network", "decoder"]


def _rank_role_candidates(max_functions: int, min_score: int) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for ea in iter_function_starts(max_functions=max_functions):
        profile = collect_function_profile(ea)
        if profile.get("error"):
            continue
        classified = classify_profile(profile, roles=_WORKFLOW_ROLES)
        if classified["score"] < min_score:
            continue
        groups[classified["primary_role"]].append(
            {
                "addr": profile["addr"],
                "name": profile["name"],
                "score": classified["score"],
                "confidence": classified["confidence"],
                "evidence": classified["evidence"],
                "suggested_name": classified["suggested_name"],
                "strings": profile["strings"][:6],
                "imports": profile["import_names"][:6],
            }
        )
    for role in groups:
        groups[role].sort(key=lambda item: (item["score"], item["name"]), reverse=True)
    return groups


def _workflow_summary(root_ea: int, depth: int, max_nodes: int) -> dict:
    chain = build_call_chain(root_ea, depth=depth, max_nodes=max_nodes)
    role_counts: dict[str, int] = defaultdict(int)
    for node in chain["nodes"]:
        role_counts[node["role"]] += 1
    return {
        **chain,
        "role_counts": dict(sorted(role_counts.items())),
        "summary": [
            f"{node['depth']}: {node['name']} ({node['role']}, {node['addr']})"
            for node in chain["nodes"][:20]
        ],
    }


def _identify_main_workflow_data(max_candidates: int, depth: int) -> dict:
    roots = find_entry_candidates(max_candidates=max_candidates)
    grouped = _rank_role_candidates(max_functions=250, min_score=3)

    workflows = []
    for root in roots:
        try:
            workflows.append(
                {
                    "root": {
                        "addr": root["addr"],
                        "name": root["name"],
                        "role": root["primary_role"],
                        "confidence": root["confidence"],
                        "evidence": root["evidence"],
                        "suggested_name": root["suggested_name"],
                    },
                    "call_chain": _workflow_summary(int(root["addr"], 16), depth, 48),
                }
            )
        except Exception as exc:
            workflows.append(
                {
                    "root": {"addr": root.get("addr"), "name": root.get("name")},
                    "error": str(exc),
                }
            )

    return {
        "entry_candidates": [
            {
                "addr": item["addr"],
                "name": item["name"],
                "confidence": item["confidence"],
                "evidence": item["evidence"],
                "suggested_name": item["suggested_name"],
            }
            for item in roots
        ],
        "role_clusters": {role: items[:8] for role, items in grouped.items()},
        "main_workflows": workflows,
    }


@tool
@idasync
@tool_timeout(180.0)
def identify_main_workflow(
    max_candidates: Annotated[int, "Maximum workflow roots to rank"] = 5,
    depth: Annotated[int, "Call-chain depth to summarize for each root"] = 3,
) -> dict:
    """Identify likely entry roots and summarize the main program workflow.
    The result highlights entry, dispatcher, init, config, and network nodes
    with evidence and suggested names. Use this before deep-diving into local
    functions when you need a stable top-down map."""

    max_candidates = max(1, min(max_candidates, 12))
    depth = max(1, min(depth, 6))
    return _identify_main_workflow_data(max_candidates, depth)


@tool
@idasync
@tool_timeout(180.0)
def cluster_functions_by_role(
    roles: Annotated[list[str] | str, "Roles to rank, or empty for defaults"] = "",
    max_functions: Annotated[int, "Maximum non-library functions to inspect"] = 200,
    min_score: Annotated[int, "Minimum heuristic score to keep a candidate"] = 3,
) -> dict:
    """Cluster functions into workflow roles such as entry, dispatcher, init,
    config loader, network, and decoder. The tool returns evidence-backed role
    assignments instead of a single forced label. Use it to build a function
    map before manual renaming."""

    if isinstance(roles, str):
        role_list = [item.strip() for item in roles.split(",") if item.strip()]
    else:
        role_list = [str(item).strip() for item in roles if str(item).strip()]
    role_list = role_list or _WORKFLOW_ROLES
    max_functions = max(1, min(max_functions, 1000))
    min_score = max(1, min(min_score, 10))

    groups: dict[str, list[dict]] = defaultdict(list)
    for ea in iter_function_starts(max_functions=max_functions):
        profile = collect_function_profile(ea)
        if profile.get("error"):
            continue
        classified = classify_profile(profile, roles=role_list)
        if classified["score"] < min_score:
            continue
        groups[classified["primary_role"]].append(
            {
                "addr": profile["addr"],
                "name": profile["name"],
                "score": classified["score"],
                "confidence": classified["confidence"],
                "evidence": classified["evidence"],
                "suggested_name": classified["suggested_name"],
                "callers": profile["caller_count"],
                "callees": profile["callee_count"],
                "strings": profile["strings"][:5],
                "imports": profile["import_names"][:5],
            }
        )

    return {
        "roles": role_list,
        "clusters": {
            role: sorted(items, key=lambda item: (item["score"], item["callees"]), reverse=True)
            for role, items in groups.items()
        },
    }


@tool
@idasync
@tool_timeout(120.0)
def summarize_call_chain(
    start_addr: Annotated[str, "Root function address or name"],
    depth: Annotated[int, "Maximum call depth to walk from the root"] = 3,
    max_nodes: Annotated[int, "Maximum graph nodes to materialize"] = 40,
) -> dict:
    """Summarize the bounded call chain from a root function. Each node is
    annotated with a workflow role guess, so the output is easier to scan than
    a raw callgraph. Use it to connect local observations back to the main flow."""

    root_ea, err = resolve_function_start(start_addr)
    if err:
        return {"root": start_addr, "nodes": [], "edges": [], "error": err}
    depth = max(1, min(depth, 8))
    max_nodes = max(1, min(max_nodes, 200))
    return _workflow_summary(root_ea, depth, max_nodes)


@tool
@idasync
@tool_timeout(180.0)
def export_workflow_report(
    root: Annotated[str, "Optional root function address or name; empty means auto-detect"] = "",
    depth: Annotated[int, "Maximum call depth to include in the report"] = 3,
) -> dict:
    """Export a compact Markdown workflow report with ranked entry candidates,
    role clusters, and a bounded call-chain summary. The report is designed for
    copy-free reuse in later prompts or project notes. Use it after a survey pass
    to anchor the rest of the analysis."""

    depth = max(1, min(depth, 6))
    if root:
        root_ea, err = resolve_function_start(root)
        if err:
            raise IDAError(err)
        workflow = _workflow_summary(root_ea, depth, 64)
        entries = [
            {
                "addr": hex(root_ea),
                "name": workflow["nodes"][0]["name"] if workflow["nodes"] else root,
            }
        ]
        clusters = {"clusters": _rank_role_candidates(max_functions=250, min_score=3)}
    else:
        detected = _identify_main_workflow_data(5, depth)
        entries = detected["entry_candidates"]
        workflow = detected["main_workflows"][0]["call_chain"] if detected["main_workflows"] else {
            "nodes": [],
            "edges": [],
            "summary": [],
            "role_counts": {},
        }
        clusters = {"clusters": detected["role_clusters"]}

    lines = ["# Workflow Report", ""]
    lines.append("## Entry Candidates")
    for item in entries[:5]:
        lines.append(
            f"- `{item['addr']}` {item['name']} ({item.get('confidence', 'unknown')})"
        )
    lines.append("")
    lines.append("## Main Call Chain")
    for line in workflow.get("summary", []):
        lines.append(f"- {line}")
    lines.append("")
    lines.append("## Role Clusters")
    for role, items in clusters.get("clusters", {}).items():
        preview = ", ".join(f"{item['name']}@{item['addr']}" for item in items[:4])
        lines.append(f"- {role}: {preview or 'no candidates'}")

    return {
        "markdown": "\n".join(lines),
        "entry_candidates": entries,
        "call_chain": workflow,
        "role_clusters": clusters.get("clusters", {}),
    }
