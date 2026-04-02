"""String decoder and configuration extraction tools."""

from __future__ import annotations

from typing import Annotated

from . import compat
from .analysis_helpers import (
    classify_profile,
    classify_strings,
    collect_function_profile,
    extract_ascii_strings_from_bytes,
    iter_function_starts,
    resolve_function_start,
)
from .api_core import _get_strings_cache
from .api_debug import dbg_ensure_running, list_breakpoints, _get_registers_general_for_thread
from .rpc import ext, tool, unsafe
from .sync import idasync, tool_timeout
from .utils import normalize_dict_list


def _decoder_candidate(profile: dict) -> dict | None:
    classified = classify_profile(profile, roles=["decoder", "config_loader", "crypto"])
    score = int(classified["score"])
    if profile.get("caller_count", 0) >= 3:
        score += 1
    if len(profile.get("strings", [])) <= 1:
        score += 1
    if "memcpy" in " ".join(profile.get("import_names", [])).lower():
        score += 1
    if score < 4:
        return None
    return {
        "addr": profile["addr"],
        "name": profile["name"],
        "score": score,
        "confidence": classified["confidence"],
        "evidence": classified["evidence"],
        "suggested_name": classified["suggested_name"],
        "callers": profile["caller_count"],
        "imports": profile["import_names"][:6],
    }


def _debug_pointer_candidates(max_pointers: int, max_length: int) -> list[dict]:
    import ida_dbg
    import idaapi

    dbg = dbg_ensure_running()
    tid = ida_dbg.get_current_thread()
    regs = _get_registers_general_for_thread(dbg, tid)
    reg_map: dict[str, int] = {}
    for reg in regs["registers"]:
        value = str(reg["value"])
        try:
            reg_map[reg["name"].upper()] = int(value, 16)
        except Exception:
            continue

    ptr_size = 8 if compat.inf_is_64bit() else 4
    stack_ptr = ida_dbg.get_sp_val() or reg_map.get("RSP") or reg_map.get("ESP")
    stack_bytes = idaapi.dbg_read_memory(stack_ptr, ptr_size * (max_pointers + 4)) if stack_ptr else None
    stack_values: list[int] = []
    if stack_bytes:
        for index in range(1, min(max_pointers + 1, 10)):
            chunk = stack_bytes[index * ptr_size : (index + 1) * ptr_size]
            if len(chunk) != ptr_size:
                break
            stack_values.append(int.from_bytes(chunk, "little"))

    candidates: list[tuple[str, int]] = []
    for reg_name, value in reg_map.items():
        if value <= 0x1000:
            continue
        candidates.append((f"reg:{reg_name}", value))
    for index, value in enumerate(stack_values):
        if value <= 0x1000:
            continue
        candidates.append((f"stack:+{(index + 1) * ptr_size:#x}", value))

    results = []
    seen: set[int] = set()
    for source, ptr in candidates:
        if ptr in seen:
            continue
        seen.add(ptr)
        data = idaapi.dbg_read_memory(ptr, max_length)
        strings = extract_ascii_strings_from_bytes(data or b"", max_results=6)
        if not strings:
            continue
        results.append({"source": source, "addr": hex(ptr), "strings": strings})
        if len(results) >= max_pointers:
            break
    return results


@tool
@idasync
@tool_timeout(180.0)
def find_string_decoder_candidates(
    max_functions: Annotated[int, "Maximum non-library functions to inspect"] = 150,
) -> dict:
    """Rank likely string decoders or lightweight config transformers. The
    output includes evidence and suggested names so you can promote the best
    candidates without pretending the classification is final. Use it before
    placing breakpoints or writing comments."""

    max_functions = max(1, min(max_functions, 1000))
    candidates = []
    for ea in iter_function_starts(max_functions=max_functions):
        profile = collect_function_profile(ea)
        if profile.get("error"):
            continue
        candidate = _decoder_candidate(profile)
        if candidate:
            candidates.append(candidate)
    candidates.sort(key=lambda item: (item["score"], item["callers"]), reverse=True)
    return {"candidates": candidates[:40]}


@tool
@idasync
@tool_timeout(120.0)
def trace_decoder_callsites(
    func: Annotated[str, "Decoder function address or name"],
    limit: Annotated[int, "Maximum callsites to materialize"] = 50,
) -> dict:
    """Trace callsites into a suspected decoder and capture local disassembly
    context around each call. This is a low-cost way to find argument setup and
    likely plaintext sinks before enabling live debugging."""

    import ida_lines
    import idaapi
    import idautils
    import idc

    ea, err = resolve_function_start(func)
    if err:
        return {"func": func, "callsites": [], "error": err}
    limit = max(1, min(limit, 200))

    callsites = []
    for callsite in idautils.CodeRefsTo(ea, 0):
        caller = idaapi.get_func(callsite)
        if not caller:
            continue
        context_lines = []
        cur = callsite
        for _ in range(2):
            cur = idc.prev_head(cur, caller.start_ea)
            if cur == idaapi.BADADDR or cur < caller.start_ea:
                break
            line = ida_lines.generate_disasm_line(cur, 0)
            context_lines.insert(0, f"{cur:#x}: {ida_lines.tag_remove(line) if line else ''}")
        line = ida_lines.generate_disasm_line(callsite, 0)
        context_lines.append(f"{callsite:#x}: {ida_lines.tag_remove(line) if line else ''}")
        callsites.append(
            {
                "callsite": hex(callsite),
                "caller_addr": hex(caller.start_ea),
                "caller_name": idaapi.get_func_name(caller.start_ea) or f"sub_{caller.start_ea:x}",
                "context": context_lines,
            }
        )
        if len(callsites) >= limit:
            break
    return {"addr": hex(ea), "name": idaapi.get_func_name(ea), "callsites": callsites}


@ext("dbg")
@unsafe
@tool
@idasync
@tool_timeout(120.0)
def collect_decrypted_strings(
    func: Annotated[str, "Optional decoder function address/name to validate current IP against"] = "",
    max_pointers: Annotated[int, "Maximum pointer sources to probe"] = 12,
    max_length: Annotated[int, "Maximum bytes to read per pointer candidate"] = 256,
) -> dict:
    """Collect probable plaintext strings from debugger-visible pointers in the
    current suspended state. If a decoder function is supplied, the tool checks
    that execution is inside that function before probing. Use it while stopped
    at or near a decoder breakpoint."""

    import ida_dbg
    import idaapi

    max_pointers = max(1, min(max_pointers, 32))
    max_length = max(16, min(max_length, 1024))
    dbg_ensure_running()
    ip = ida_dbg.get_ip_val()
    if ip is None:
        return {"strings": [], "error": "Debugger is not suspended"}

    if func:
        func_ea, err = resolve_function_start(func)
        if err:
            return {"strings": [], "error": err}
        current = idaapi.get_func(ip)
        if not current or current.start_ea != func_ea:
            return {
                "strings": [],
                "error": "Current IP is not inside the requested decoder function",
                "ip": hex(ip),
                "expected_func": hex(func_ea),
            }

    hits = _debug_pointer_candidates(max_pointers, max_length)
    return {
        "ip": hex(ip),
        "strings": hits,
        "breakpoints": list_breakpoints(),
    }


@tool
@idasync
@tool_timeout(120.0)
def annotate_strings_back_to_xrefs(
    items: Annotated[list[dict] | dict, "Decoded string items with callsite/addr/xrefs and text"],
    prefix: Annotated[str, "Comment prefix to prepend before the recovered text"] = "decoded",
) -> list[dict]:
    """Write recovered plaintext or config values back to callsites or other
    addresses as repeatable comments. The tool accepts flexible item shapes so it
    can consume earlier tool output with minimal massaging. Use it after you have
    validated the recovered text."""

    import idaapi

    records = normalize_dict_list(items)
    results = []
    for record in records:
        text = str(record.get("string") or record.get("text") or "").strip()
        comment = f"{prefix}: {text}" if text else prefix
        targets = []
        for key in ("callsite", "addr"):
            if record.get(key):
                targets.append(str(record[key]))
        for item in record.get("xrefs", []) or []:
            if isinstance(item, str):
                targets.append(item)
            elif isinstance(item, dict) and item.get("addr"):
                targets.append(str(item["addr"]))
        deduped = []
        seen = set()
        for target in targets:
            if target in seen:
                continue
            seen.add(target)
            deduped.append(target)

        status = {"targets": deduped, "comment": comment, "updated": []}
        for target in deduped:
            try:
                idaapi.set_cmt(int(target, 16), comment, True)
                status["updated"].append(target)
            except Exception as exc:
                status.setdefault("errors", []).append({"addr": target, "error": str(exc)})
        results.append(status)
    return results


@tool
@idasync
@tool_timeout(180.0)
def extract_config_artifacts(
    max_strings: Annotated[int, "Maximum database strings to inspect"] = 500,
) -> dict:
    """Extract URLs, IPs, registry paths, file paths, mutex hints, and related
    configuration artifacts from database strings. This is static triage, not a
    claim that the values are definitely live at runtime. Use it to build IOC and
    config checklists quickly."""

    max_strings = max(1, min(max_strings, 5000))
    strings = [text for _, text in _get_strings_cache()[:max_strings]]
    artifacts = classify_strings(strings)

    loader_candidates = []
    for ea in iter_function_starts(max_functions=150):
        profile = collect_function_profile(ea)
        classified = classify_profile(profile, roles=["config_loader", "network"])
        if classified["score"] < 4:
            continue
        loader_candidates.append(
            {
                "addr": profile["addr"],
                "name": profile["name"],
                "role": classified["primary_role"],
                "confidence": classified["confidence"],
                "evidence": classified["evidence"],
            }
        )
    loader_candidates.sort(key=lambda item: (item["confidence"], item["name"]), reverse=True)

    return {
        "artifacts": artifacts,
        "loader_candidates": loader_candidates[:20],
    }
