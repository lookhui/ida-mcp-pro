"""Reusable dynamic analysis orchestration tools."""

from __future__ import annotations

from hashlib import sha1
from typing import Annotated

from . import compat
from .analysis_helpers import extract_ascii_strings_from_bytes, resolve_function_start
from .api_debug import dbg_ensure_running, list_breakpoints, _get_registers_general_for_thread
from .rpc import ext, tool, unsafe
from .sync import idasync, tool_timeout
from .utils import parse_address


def _snapshot_state(stack_bytes: int) -> dict:
    import ida_dbg
    import idaapi

    dbg = dbg_ensure_running()
    tid = ida_dbg.get_current_thread()
    regs = _get_registers_general_for_thread(dbg, tid)
    reg_map: dict[str, str] = {reg["name"].upper(): reg["value"] for reg in regs["registers"]}
    sp = ida_dbg.get_sp_val()
    stack_data = idaapi.dbg_read_memory(sp, stack_bytes) if sp is not None else None
    return {
        "thread_id": tid,
        "registers": regs["registers"],
        "register_map": reg_map,
        "stack_pointer": hex(sp) if sp is not None else None,
        "stack_bytes": stack_data.hex() if stack_data else None,
        "stack_ascii": extract_ascii_strings_from_bytes(stack_data or b"", max_results=6),
    }


def _parse_reg_int(reg_map: dict[str, str], name: str) -> str | None:
    value = reg_map.get(name)
    if not value:
        return None
    try:
        int(value, 16)
    except Exception:
        return None
    return value


def _run_to_ea(target: int) -> dict:
    import ida_dbg
    import idaapi

    dbg_ensure_running()
    if not idaapi.run_to(target):
        return {"target": hex(target), "error": "Failed to run to address"}
    ip = ida_dbg.get_ip_val()
    return {"target": hex(target), "ip": hex(ip) if ip is not None else None}


@ext("dbg")
@unsafe
@tool
@idasync
def run_to_address(
    addr: Annotated[str, "Target execution address in the debuggee"],
) -> dict:
    """Run the debugger to an address and return the resulting instruction
    pointer. This is a thin orchestration wrapper for common 'run-to' workflows.
    Use it when you want higher-level scripts to talk in terms of analysis steps
    instead of raw debugger primitives."""

    import ida_dbg

    target = parse_address(addr)
    result = _run_to_ea(target)
    result["requested"] = addr
    return result


@ext("dbg")
@unsafe
@tool
@idasync
def run_until_function(
    name: Annotated[str, "Function address or name to run to"],
) -> dict:
    """Run execution until a function entry address is reached. This resolves
    names before delegating to the lower-level run-to primitive. Use it for
    natural-language workflows like 'run to decoder' or 'run to config loader'."""

    ea, err = resolve_function_start(name)
    if err:
        return {"function": name, "error": err}
    result = _run_to_ea(ea)
    result["function"] = name
    return result


@ext("dbg")
@unsafe
@tool
@idasync
@tool_timeout(120.0)
def break_on_all_callers(
    func: Annotated[str, "Function address or name whose callers should be breakpointed"],
) -> dict:
    """Set execution breakpoints on every direct caller of a function. This is
    useful for sampling decoder, config loader, and validation paths without
    manually enumerating callsites first."""

    import idaapi
    import idautils

    ea, err = resolve_function_start(func)
    if err:
        return {"function": func, "breakpoints": [], "error": err}
    existing = {bp["addr"] for bp in list_breakpoints()}
    results = []
    for site in idautils.CodeRefsTo(ea, 0):
        if hex(site) in existing:
            results.append({"addr": hex(site), "ok": True, "existing": True})
            continue
        if idaapi.add_bpt(site, 0, idaapi.BPT_SOFT):
            results.append({"addr": hex(site), "ok": True})
        else:
            results.append({"addr": hex(site), "error": "Failed to set breakpoint"})
    return {"function": hex(ea), "breakpoints": results}


@ext("dbg")
@unsafe
@tool
@idasync
def snapshot_registers_and_stack(
    stack_bytes: Annotated[int, "Number of stack bytes to capture"] = 128,
) -> dict:
    """Capture general-purpose registers and a stack snapshot from the current
    suspended state. This is meant to be reused by other workflows, so the output
    is structured and intentionally compact."""

    stack_bytes = max(16, min(stack_bytes, 4096))
    return _snapshot_state(stack_bytes)


@ext("dbg")
@unsafe
@tool
@idasync
def watch_memory_range(
    addr: Annotated[str, "Start address of the memory range to observe"],
    size: Annotated[int, "Number of bytes to observe"],
    previous_hex: Annotated[str, "Optional previous hex snapshot for diffing"] = "",
    install_watchpoint: Annotated[bool, "Attempt to install a data breakpoint when supported"] = False,
) -> dict:
    """Read a memory range, optionally diff it against a prior snapshot, and
    try to install a data breakpoint when requested. The diff path is always
    available; the watchpoint path is best-effort because debugger backends vary."""

    import idc
    import idaapi

    dbg_ensure_running()
    ea = int(addr, 0)
    size = max(1, min(size, 0x10000))
    data = idaapi.dbg_read_memory(ea, size) or b""
    changed = []
    if previous_hex:
        try:
            old = bytes.fromhex(previous_hex)
            for index, (cur, prev) in enumerate(zip(data, old, strict=False)):
                if cur != prev:
                    changed.append({"offset": index, "old": f"{prev:02x}", "new": f"{cur:02x}"})
        except Exception:
            changed = []

    watch_status = None
    if install_watchpoint:
        try:
            watch_status = bool(idc.add_bpt(ea, size, idc.BPT_RDWR))
        except Exception as exc:
            watch_status = str(exc)

    return {
        "addr": hex(ea),
        "size": size,
        "data": data.hex(),
        "sha1": sha1(data).hexdigest(),
        "ascii": extract_ascii_strings_from_bytes(data, max_results=8),
        "changed_offsets": changed[:64],
        "watchpoint": watch_status,
    }


@ext("dbg")
@unsafe
@tool
@idasync
@tool_timeout(120.0)
def collect_args_on_breakpoint(
    func: Annotated[str, "Optional function address/name to validate or run to first"] = "",
    run_to_entry: Annotated[bool, "Run to the requested function entry before sampling"] = False,
    max_args: Annotated[int, "Maximum argument candidates per ABI view"] = 6,
    stack_bytes: Annotated[int, "Number of stack bytes to include in the capture"] = 96,
) -> dict:
    """Collect argument candidates from registers and the stack at the current
    suspended state. If requested, the debugger first runs to the supplied
    function entry. Use it to capture repeated call shapes for decoders and parsers."""

    import ida_dbg
    import idaapi

    if func and run_to_entry:
        func_ea, err = resolve_function_start(func)
        if err:
            return {"args": {}, "error": err}
        if not idaapi.run_to(func_ea):
            return {"args": {}, "error": "Failed to run to function entry"}

    state = _snapshot_state(max(16, min(stack_bytes, 1024)))
    reg_map = state["register_map"]
    ptr_size = 8 if compat.inf_is_64bit() else 4
    stack_values = []
    if state["stack_bytes"]:
        raw = bytes.fromhex(state["stack_bytes"])
        for index in range(min(max_args + 1, 8)):
            chunk = raw[index * ptr_size : (index + 1) * ptr_size]
            if len(chunk) != ptr_size:
                break
            stack_values.append(hex(int.from_bytes(chunk, "little")))

    args = {
        "windows_x64": [
            _parse_reg_int(reg_map, reg) for reg in ["RCX", "RDX", "R8", "R9"][:max_args]
        ],
        "sysv_x64": [
            _parse_reg_int(reg_map, reg) for reg in ["RDI", "RSI", "RDX", "RCX", "R8", "R9"][:max_args]
        ],
        "x86_stack": stack_values[1 : 1 + max_args],
    }
    return {
        "ip": hex(ida_dbg.get_ip_val()) if ida_dbg.get_ip_val() is not None else None,
        "args": args,
        "snapshot": state,
    }


@ext("dbg")
@unsafe
@tool
@idasync
@tool_timeout(180.0)
def trace_return_values(
    func: Annotated[str, "Function address or name whose returns should be sampled"],
    max_hits: Annotated[int, "Maximum return hits to collect before stopping"] = 5,
    wait_seconds: Annotated[int, "Maximum seconds to wait for each hit"] = 10,
) -> dict:
    """Trace return values by placing breakpoints on the instructions after
    direct calls to a target function. This is intentionally bounded and keeps
    the breakpoint footprint small. Use it for quick empirical validation rather
    than long-running tracing sessions."""

    import ida_dbg
    import idaapi
    import idautils
    import idc

    dbg_ensure_running()
    target_ea, err = resolve_function_start(func)
    if err:
        return {"function": func, "hits": [], "error": err}
    max_hits = max(1, min(max_hits, 20))
    wait_seconds = max(1, min(wait_seconds, 120))

    existing = {bp["addr"] for bp in list_breakpoints()}
    return_sites = []
    added = []
    for callsite in idautils.CodeRefsTo(target_ea, 0):
        next_ea = idc.next_head(callsite, idaapi.BADADDR)
        if next_ea == idaapi.BADADDR:
            continue
        return_sites.append(next_ea)
        if hex(next_ea) in existing:
            continue
        if idaapi.add_bpt(next_ea, 0, idaapi.BPT_SOFT):
            added.append(next_ea)

    hits = []
    try:
        for _ in range(max_hits):
            if not idaapi.continue_process():
                break
            event = ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, wait_seconds)
            if event <= 0:
                break
            ip = ida_dbg.get_ip_val()
            if ip not in return_sites:
                continue
            state = _snapshot_state(64)
            reg_map = state["register_map"]
            hits.append(
                {
                    "ip": hex(ip),
                    "return_value_candidates": {
                        "rax": reg_map.get("RAX") or reg_map.get("EAX"),
                        "rdx": reg_map.get("RDX") or reg_map.get("EDX"),
                    },
                    "snapshot": {
                        "thread_id": state["thread_id"],
                        "stack_pointer": state["stack_pointer"],
                    },
                }
            )
    finally:
        for ea in added:
            try:
                idaapi.del_bpt(ea)
            except Exception:
                pass

    return {
        "function": hex(target_ea),
        "hits": hits,
        "added_breakpoints": [hex(ea) for ea in added],
    }
