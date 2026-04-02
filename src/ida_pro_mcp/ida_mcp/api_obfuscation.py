"""Obfuscation detection and restoration guidance tools."""

from __future__ import annotations

from typing import Annotated

from .analysis_helpers import (
    collect_function_profile,
    iter_function_starts,
    resolve_function_start,
    summarize_indirect_target_hints,
)
from .rpc import tool
from .sync import idasync, tool_timeout


def _score_obfuscation(profile: dict) -> list[dict]:
    findings: list[dict] = []
    block_count = int(profile.get("block_count", 0) or 0)
    max_preds = int(profile.get("max_predecessors", 0) or 0)
    indirect_calls = profile.get("indirect_calls", []) or []
    unreachable = profile.get("unreachable_blocks", []) or []
    hub_blocks = profile.get("hub_blocks", []) or []

    if block_count >= 12 and max_preds >= 4 and hub_blocks:
        findings.append(
            {
                "pattern": "control_flow_flattening",
                "confidence": "medium" if block_count < 20 else "high",
                "evidence": [
                    f"block_count={block_count}",
                    f"max_predecessors={max_preds}",
                    f"hub_blocks={', '.join(hub_blocks[:4])}",
                ],
                "suggested_actions": [
                    "Rename the hub block as a dispatcher candidate",
                    "Track the state variable around repeated compare chains",
                    "Diff reachable and business-logic blocks before patching",
                ],
            }
        )
    if indirect_calls:
        findings.append(
            {
                "pattern": "indirect_branching",
                "confidence": "medium" if len(indirect_calls) < 4 else "high",
                "evidence": [site["site"] for site in indirect_calls[:8]],
                "suggested_actions": [
                    "Inspect predecessor instructions for target materialization",
                    "Compare jump targets against imports and local function starts",
                ],
            }
        )
    if unreachable:
        findings.append(
            {
                "pattern": "dead_or_junk_blocks",
                "confidence": "medium",
                "evidence": unreachable[:12],
                "suggested_actions": [
                    "Mark unreachable blocks for manual review before deleting",
                    "Compare xrefs and predecessor counts to avoid removing error paths",
                ],
            }
        )
    if int(profile.get("max_successors", 0) or 0) >= 4:
        findings.append(
            {
                "pattern": "switch_or_jumptable_shell",
                "confidence": "medium",
                "evidence": [f"max_successors={profile.get('max_successors')}"],
                "suggested_actions": [
                    "Check whether the hub block is a real switch or an obfuscated dispatcher",
                    "Recover state constants before naming case handlers",
                ],
            }
        )
    return findings


@tool
@idasync
@tool_timeout(180.0)
def detect_obfuscation_patterns(
    targets: Annotated[list[str] | str, "Function addresses/names, or empty to auto-scan"] = "",
    max_functions: Annotated[int, "Maximum auto-scanned functions when targets are empty"] = 120,
) -> dict:
    """Detect common obfuscation patterns with evidence, confidence, and
    suggested next actions. The goal is to return restoration guidance instead
    of a bare 'looks obfuscated' label. Use it to prioritize which functions
    deserve manual cleanup first."""

    if isinstance(targets, str):
        target_list = [item.strip() for item in targets.split(",") if item.strip()]
    else:
        target_list = [str(item).strip() for item in targets if str(item).strip()]

    starts: list[int] = []
    if target_list:
        for target in target_list:
            ea, err = resolve_function_start(target)
            if err:
                return {"targets": target_list, "results": [], "error": err}
            starts.append(ea)
    else:
        starts = iter_function_starts(max_functions=max(1, min(max_functions, 1000)))

    results = []
    for ea in starts:
        profile = collect_function_profile(ea)
        if profile.get("error"):
            continue
        findings = _score_obfuscation(profile)
        if not findings:
            continue
        results.append(
            {
                "addr": profile["addr"],
                "name": profile["name"],
                "findings": findings,
                "summary_score": len(findings),
            }
        )
    results.sort(key=lambda item: item["summary_score"], reverse=True)
    return {"results": results}


@tool
@idasync
@tool_timeout(120.0)
def recover_flattened_dispatcher(
    func: Annotated[str, "Function address or name to inspect as a dispatcher candidate"],
) -> dict:
    """Recover dispatcher-oriented evidence from a flattened function. The tool
    identifies hub blocks, candidate state constants, and low-risk naming hints.
    Use it when a function appears to route execution through one central block."""

    ea, err = resolve_function_start(func)
    if err:
        return {"func": func, "dispatcher_candidates": [], "error": err}
    profile = collect_function_profile(ea, include_decompile=True)
    constants = [value for value in profile.get("constants", []) if value not in {0, 1, -1}][:16]
    findings = _score_obfuscation(profile)
    dispatcher = next(
        (item for item in findings if item["pattern"] == "control_flow_flattening"),
        None,
    )
    return {
        "addr": profile["addr"],
        "name": profile["name"],
        "dispatcher_candidates": profile.get("hub_blocks", []),
        "state_constants": constants,
        "confidence": dispatcher["confidence"] if dispatcher else "low",
        "evidence": dispatcher["evidence"] if dispatcher else [],
        "suggested_actions": dispatcher["suggested_actions"] if dispatcher else [],
        "notes": [
            "Decompiler control flow may be misleading; validate with basic blocks",
            "Track repeated state compares before renaming case handlers",
        ],
    }


@tool
@idasync
@tool_timeout(120.0)
def mark_dead_blocks(
    func: Annotated[str, "Function address or name to scan for dead blocks"],
    apply_comments: Annotated[bool, "Write repeatable comments to candidate block starts"] = False,
) -> dict:
    """Locate unreachable basic blocks and optionally annotate them in the IDB.
    This favors low-risk marking over destructive cleanup, so you can validate
    the evidence before patching. Use it to separate likely junk from live logic."""

    import idaapi

    ea, err = resolve_function_start(func)
    if err:
        return {"func": func, "dead_blocks": [], "error": err}
    profile = collect_function_profile(ea)
    dead_blocks = profile.get("unreachable_blocks", [])
    results = []
    for block in dead_blocks:
        entry = {"block": block, "commented": False}
        if apply_comments:
            try:
                idaapi.set_cmt(int(block, 16), "obfuscation: dead/junk block candidate", True)
                entry["commented"] = True
            except Exception as exc:
                entry["error"] = str(exc)
        results.append(entry)
    return {
        "addr": profile["addr"],
        "name": profile["name"],
        "dead_blocks": results,
        "evidence": [f"unreachable_count={len(dead_blocks)}"],
    }


@tool
@idasync
@tool_timeout(120.0)
def suggest_indirect_call_targets(
    addr: Annotated[str, "Instruction address or containing function address/name"],
) -> dict:
    """Suggest likely targets for indirect calls or jumps by backtracking nearby
    target materialization instructions. The result is heuristic and keeps the
    evidence chain visible. Use it before making high-confidence renames."""

    import idaapi

    try:
        target_ea, err = resolve_function_start(addr)
        if err:
            from .utils import parse_address

            insn_ea = parse_address(addr)
            func = idaapi.get_func(insn_ea)
            if not func:
                return {"addr": addr, "suggestions": [], "error": "Address is not inside a function"}
            suggestions = summarize_indirect_target_hints(func.start_ea, insn_ea)
            return {
                "addr": hex(insn_ea),
                "function": hex(func.start_ea),
                "suggestions": suggestions,
            }
    except Exception as exc:
        return {"addr": addr, "suggestions": [], "error": str(exc)}

    profile = collect_function_profile(target_ea)
    suggestions = []
    for site in profile.get("indirect_calls", []):
        suggestions.append(
            {
                "site": site["site"],
                "operand": site.get("operand"),
                "candidates": summarize_indirect_target_hints(target_ea, int(site["site"], 16)),
            }
        )
    return {
        "addr": profile["addr"],
        "name": profile["name"],
        "suggestions": suggestions,
    }
