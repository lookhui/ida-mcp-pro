"""Project-level batch tagging and reporting tools."""

from __future__ import annotations

from collections import defaultdict
from typing import Annotated

from .analysis_helpers import (
    classify_profile,
    classify_strings,
    collect_function_profile,
    find_entry_candidates,
    iter_function_starts,
    parse_snapshot,
    rank_behaviors,
    summarize_memory_call_risks,
)
from .api_core import _get_strings_cache
from .api_obfuscation import _score_obfuscation
from .rpc import tool
from .sync import idasync, tool_timeout


def _function_tags(profile: dict) -> list[str]:
    tags = []
    role = classify_profile(profile)
    if role["score"] >= 3:
        tags.append(role["primary_role"])
    tags.extend(item["tag"] for item in rank_behaviors(profile.get("import_names", []), profile.get("strings", [])))
    if _score_obfuscation(profile):
        tags.append("obfuscation")
    if summarize_memory_call_risks(profile):
        tags.append("audit")
    deduped = []
    seen = set()
    for tag in tags:
        if tag in seen:
            continue
        seen.add(tag)
        deduped.append(tag)
    return deduped


@tool
@idasync
@tool_timeout(180.0)
def batch_tag_all_functions(
    max_functions: Annotated[int, "Maximum non-library functions to tag"] = 200,
    apply_comments: Annotated[bool, "Write a repeatable tag comment to each tagged function"] = False,
) -> dict:
    """Batch-tag functions with role, malware, obfuscation, and audit hints.
    The tags are meant to speed up manual review, and can optionally be written
    back as repeatable comments on function starts."""

    import idaapi

    max_functions = max(1, min(max_functions, 2000))
    tagged = []
    for ea in iter_function_starts(max_functions=max_functions):
        profile = collect_function_profile(ea)
        tags = _function_tags(profile)
        if not tags:
            continue
        if apply_comments:
            try:
                idaapi.set_cmt(ea, f"tags: {', '.join(tags)}", True)
            except Exception:
                pass
        tagged.append({"addr": profile["addr"], "name": profile["name"], "tags": tags})
    return {"functions": tagged}


@tool
@idasync
@tool_timeout(180.0)
def export_project_summary(
    max_functions: Annotated[int, "Maximum non-library functions to summarize"] = 220,
) -> dict:
    """Export a compact project summary with entry candidates, role counts,
    top tagged functions, obfuscation hits, IOC buckets, and audit hotspots.
    Use it as a stable snapshot for later diffs or team handoff."""

    max_functions = max(1, min(max_functions, 2000))
    role_counts: dict[str, int] = defaultdict(int)
    obfuscated = []
    risky = []
    tagged = []
    for ea in iter_function_starts(max_functions=max_functions):
        profile = collect_function_profile(ea)
        role = classify_profile(profile)
        if role["score"] >= 3:
            role_counts[role["primary_role"]] += 1
        obs = _score_obfuscation(profile)
        if obs:
            obfuscated.append({"addr": profile["addr"], "name": profile["name"], "patterns": obs})
        sinks = summarize_memory_call_risks(profile)
        if sinks:
            risky.append({"addr": profile["addr"], "name": profile["name"], "sinks": sinks})
        tags = _function_tags(profile)
        if tags:
            tagged.append({"addr": profile["addr"], "name": profile["name"], "tags": tags})

    iocs = classify_strings([text for _, text in _get_strings_cache()[:800]])
    entries = find_entry_candidates(max_candidates=5)
    lines = ["# Project Summary", ""]
    lines.append("## Entry Candidates")
    for entry in entries:
        lines.append(f"- `{entry['addr']}` {entry['name']} ({entry['confidence']})")
    lines.append("")
    lines.append("## Role Counts")
    for role, count in sorted(role_counts.items()):
        lines.append(f"- {role}: {count}")
    lines.append("")
    lines.append("## Review Priorities")
    for item in tagged[:10]:
        lines.append(f"- `{item['addr']}` {item['name']}: {', '.join(item['tags'])}")

    snapshot = {
        "entry_candidates": [{"addr": item["addr"], "name": item["name"]} for item in entries],
        "role_counts": dict(sorted(role_counts.items())),
        "obfuscated_functions": obfuscated[:20],
        "audit_hotspots": risky[:20],
        "tagged_functions": tagged[:40],
        "iocs": iocs,
    }
    return {"markdown": "\n".join(lines), "snapshot": snapshot}


@tool
@idasync
def diff_analysis_between_snapshots(
    snapshot_a: Annotated[dict | str, "Older snapshot dict or JSON string"],
    snapshot_b: Annotated[dict | str, "Newer snapshot dict or JSON string"],
) -> dict:
    """Diff two exported project snapshots and highlight changes in entries,
    role counts, tagged functions, and IOC buckets. This tool is pure and does
    not require live IDA state beyond the input snapshots."""

    a = parse_snapshot(snapshot_a)
    b = parse_snapshot(snapshot_b)

    roles_a = a.get("role_counts", {})
    roles_b = b.get("role_counts", {})
    all_roles = sorted(set(roles_a) | set(roles_b))
    role_diff = {
        role: {"before": roles_a.get(role, 0), "after": roles_b.get(role, 0)}
        for role in all_roles
        if roles_a.get(role, 0) != roles_b.get(role, 0)
    }

    tags_a = {item["addr"]: item.get("tags", []) for item in a.get("tagged_functions", [])}
    tags_b = {item["addr"]: item.get("tags", []) for item in b.get("tagged_functions", [])}
    added_functions = [addr for addr in tags_b if addr not in tags_a]
    removed_functions = [addr for addr in tags_a if addr not in tags_b]

    iocs_a = a.get("iocs", {})
    iocs_b = b.get("iocs", {})
    ioc_buckets = sorted(set(iocs_a) | set(iocs_b))
    ioc_diff = {
        bucket: {"before": len(iocs_a.get(bucket, [])), "after": len(iocs_b.get(bucket, []))}
        for bucket in ioc_buckets
        if len(iocs_a.get(bucket, [])) != len(iocs_b.get(bucket, []))
    }

    return {
        "role_diff": role_diff,
        "added_tagged_functions": added_functions,
        "removed_tagged_functions": removed_functions,
        "ioc_diff": ioc_diff,
    }


@tool
@idasync
@tool_timeout(180.0)
def prioritize_functions_for_manual_review(
    max_functions: Annotated[int, "Maximum non-library functions to score"] = 180,
) -> dict:
    """Prioritize functions for manual review by combining workflow, malware,
    obfuscation, and audit signals into one sortable list. This is intended for
    triage order, not for replacing detailed analysis."""

    max_functions = max(1, min(max_functions, 2000))
    results = []
    for ea in iter_function_starts(max_functions=max_functions):
        profile = collect_function_profile(ea)
        role = classify_profile(profile)
        behaviors = rank_behaviors(profile.get("import_names", []), profile.get("strings", []))
        obfuscation = _score_obfuscation(profile)
        audit = summarize_memory_call_risks(profile)
        score = role["score"] + len(behaviors) * 2 + len(obfuscation) * 3 + len(audit) * 2
        if score == 0:
            continue
        results.append(
            {
                "addr": profile["addr"],
                "name": profile["name"],
                "priority_score": score,
                "role_hint": role["primary_role"],
                "behavior_tags": [item["tag"] for item in behaviors],
                "obfuscation": [item["pattern"] for item in obfuscation],
                "audit": [item["sink"] for item in audit],
            }
        )
    results.sort(key=lambda item: (item["priority_score"], item["name"]), reverse=True)
    return {"priorities": results[:50]}
