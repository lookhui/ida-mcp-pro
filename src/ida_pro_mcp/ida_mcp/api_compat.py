"""Backward-compatible tool aliases for legacy MCP clients.

These wrappers preserve the older tool names that some clients still call,
while delegating to the newer implementations that replaced them.
"""

import re
from typing import Annotated

import idaapi
import idautils

from .api_analysis import analyze_batch, find, insn_query
from .api_core import _get_strings_cache
from .api_debug import (
    dbg_bps,
    dbg_gpregs,
    dbg_gpregs_remote,
    dbg_read,
    dbg_regs,
    dbg_regs_named,
    dbg_regs_named_remote,
    dbg_regs_remote,
    dbg_stacktrace,
    dbg_toggle_bp,
    dbg_write,
)
from .api_memory import get_int
from .api_resources import (
    cursor_resource,
    idb_entrypoints_resource,
    idb_metadata_resource,
    idb_segments_resource,
    structs_resource,
    types_resource,
)
from .api_types import type_apply_batch, type_inspect
from .rpc import ext, tool, unsafe
from .sync import idasync
from .utils import get_callers, get_function, normalize_dict_list, normalize_list_input, paginate, parse_address, pattern_filter


def _call_raw(func, *args, **kwargs):
    target = getattr(func, "__wrapped__", func)
    return target(*args, **kwargs)


def _resolve_ea(query: str) -> int:
    try:
        return parse_address(query)
    except Exception:
        ea = idaapi.get_name_ea(idaapi.BADADDR, query)
        if ea == idaapi.BADADDR:
            raise ValueError(f"Failed to resolve address/name: {query}")
        return ea


def _iter_exec_ranges() -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if seg and (seg.perm & idaapi.SEGPERM_EXEC):
            ranges.append((seg.start_ea, seg.end_ea))
    return ranges


def _next_head(ea: int, max_ea: int) -> int:
    next_ea = idaapi.next_head(ea, max_ea)
    return next_ea if next_ea != idaapi.BADADDR else idaapi.BADADDR


def _decode_mnem(ea: int) -> str | None:
    insn = idaapi.insn_t()
    if idaapi.decode_insn(insn, ea) <= 0:
        return None
    mnem = idaapi.print_insn_mnem(ea)
    if not mnem:
        return None
    return str(mnem).lower()


def _parse_sequence(text: str) -> list[str]:
    return [part.lower() for part in re.split(r"[\s,;]+", text.strip()) if part.strip()]


def _legacy_string_rows() -> list[dict]:
    return [
        {"addr": hex(ea), "length": len(text), "value": text}
        for ea, text in _get_strings_cache()
    ]


@tool
@idasync
def analyze_funcs(
    addrs: Annotated[list[str] | str, "Function addresses to comprehensively analyze"],
) -> list[dict]:
    """Compatibility alias for the legacy analyze_funcs tool."""
    return _call_raw(analyze_batch, addrs)


@tool
@idasync
def analyze_strings(
    filters: Annotated[list[str] | str, "String filters to apply"],
    limit: Annotated[int, "Max matches per filter (default: 1000, max: 10000)"] = 1000,
    offset: Annotated[int, "Skip first N matches (default: 0)"] = 0,
) -> list[dict]:
    """Compatibility alias for the legacy analyze_strings tool."""
    filters = normalize_list_input(filters)
    if limit <= 0 or limit > 10000:
        limit = 10000

    rows = _legacy_string_rows()
    results = []
    for pattern in filters:
        filtered = pattern_filter(rows, pattern, "value")
        page = paginate(filtered, offset, limit)
        results.append(
            {
                "filter": pattern,
                "matches": page["data"],
                "next_offset": page["next_offset"],
                "total": len(filtered),
            }
        )
    return results


@tool
@idasync
def apply_types(
    applications: Annotated[
        dict | list[dict] | str,
        "Batch type applications in the legacy apply_types shape",
    ],
) -> dict:
    """Compatibility alias for the legacy apply_types tool."""
    return _call_raw(type_apply_batch, applications)


@tool
@idasync
def callers(
    addrs: Annotated[list[str] | str, "Function addresses to get callers for"],
) -> list[dict]:
    """Compatibility alias for the legacy callers tool."""
    addrs = normalize_list_input(addrs)
    results = []
    for addr in addrs:
        try:
            items = get_callers(addr, limit=200)
            results.append(
                {
                    "addr": addr,
                    "callers": items,
                    "more": len(items) >= 200,
                    "error": None,
                }
            )
        except Exception as exc:
            results.append({"addr": addr, "callers": None, "error": str(exc)})
    return results


@tool
@idasync
def cursor_addr() -> str:
    """Compatibility alias for the legacy cursor_addr tool."""
    return str(_call_raw(cursor_resource).get("addr"))


@tool
@idasync
def cursor_func() -> dict | None:
    """Compatibility alias for the legacy cursor_func tool."""
    return _call_raw(cursor_resource).get("function")


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_callstack() -> list[dict]:
    """Compatibility alias for the legacy dbg_callstack tool."""
    return _call_raw(dbg_stacktrace)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_current_gpregs() -> dict:
    """Compatibility alias for the legacy dbg_current_gpregs tool."""
    return _call_raw(dbg_gpregs)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_current_regs(
    register_names: Annotated[
        str, "Comma-separated register names (e.g., 'RAX, RBX, RCX')"
    ],
) -> dict:
    """Compatibility alias for the legacy dbg_current_regs tool."""
    return _call_raw(dbg_regs_named, register_names)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_enable_bp(items: list[dict] | dict) -> list[dict]:
    """Compatibility alias for the legacy dbg_enable_bp tool."""
    return _call_raw(dbg_toggle_bp, items)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_gpregs_thread(
    tids: Annotated[list[int] | int, "Thread ID(s) to get GP registers for"],
) -> list[dict]:
    """Compatibility alias for the legacy dbg_gpregs_thread tool."""
    return _call_raw(dbg_gpregs_remote, tids)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_list_bps() -> list[dict]:
    """Compatibility alias for the legacy dbg_list_bps tool."""
    return _call_raw(dbg_bps)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_read_mem(regions: list[dict] | dict) -> list[dict]:
    """Compatibility alias for the legacy dbg_read_mem tool."""
    return _call_raw(dbg_read, regions)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_regs_cur() -> dict:
    """Compatibility alias for the legacy dbg_regs_cur tool."""
    return _call_raw(dbg_regs)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_regs_for_thread(
    thread_id: Annotated[int, "Thread ID"],
    register_names: Annotated[
        str, "Comma-separated register names (e.g., 'RAX, RBX, RCX')"
    ],
) -> dict:
    """Compatibility alias for the legacy dbg_regs_for_thread tool."""
    return _call_raw(dbg_regs_named_remote, thread_id, register_names)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_regs_thread(
    tids: Annotated[list[int] | int, "Thread ID(s) to get registers for"],
) -> list[dict]:
    """Compatibility alias for the legacy dbg_regs_thread tool."""
    return _call_raw(dbg_regs_remote, tids)


@ext("dbg")
@unsafe
@tool
@idasync
def dbg_write_mem(regions: list[dict] | dict) -> list[dict]:
    """Compatibility alias for the legacy dbg_write_mem tool."""
    return _call_raw(dbg_write, regions)


@tool
@idasync
def entrypoints() -> list[dict]:
    """Compatibility alias for the legacy entrypoints tool."""
    return _call_raw(idb_entrypoints_resource)


@tool
@idasync
def find_insn_operands(
    patterns: Annotated[list[dict] | dict | str, "Legacy operand search patterns"],
    limit: Annotated[int, "Max matches per pattern (default: 1000, max: 10000)"] = 1000,
    offset: Annotated[int, "Skip first N matches (default: 0)"] = 0,
) -> list[dict]:
    """Compatibility alias for the legacy find_insn_operands tool."""
    queries = normalize_dict_list(patterns)
    normalized = []
    for query in queries:
        item = dict(query)
        item.setdefault("count", limit)
        item.setdefault("offset", offset)
        item.setdefault("allow_broad", True)
        normalized.append(item)
    return _call_raw(insn_query, normalized)


@tool
@idasync
def find_insns(
    sequences: Annotated[list[str] | str, "Instruction mnemonic sequences to search for"],
    limit: Annotated[int, "Max matches per sequence (default: 1000, max: 10000)"] = 1000,
    offset: Annotated[int, "Skip first N matches (default: 0)"] = 0,
) -> list[dict]:
    """Compatibility alias for the legacy find_insns tool."""
    sequences = normalize_list_input(sequences)
    if limit <= 0 or limit > 10000:
        limit = 10000

    exec_ranges = _iter_exec_ranges()
    results = []
    for sequence in sequences:
        mnems = _parse_sequence(sequence)
        if not mnems:
            results.append(
                {
                    "sequence": sequence,
                    "matches": [],
                    "n": 0,
                    "cursor": {"done": True},
                    "error": "Empty sequence",
                }
            )
            continue

        matches: list[str] = []
        skipped = 0
        more = False
        for start_ea, end_ea in exec_ranges:
            ea = start_ea
            while ea != idaapi.BADADDR and ea < end_ea:
                if _decode_mnem(ea) == mnems[0]:
                    cur = ea
                    matched = True
                    for mnem in mnems[1:]:
                        cur = _next_head(cur, end_ea)
                        if cur == idaapi.BADADDR or _decode_mnem(cur) != mnem:
                            matched = False
                            break
                    if matched:
                        if skipped < offset:
                            skipped += 1
                        else:
                            matches.append(hex(ea))
                            if len(matches) >= limit:
                                more = True
                                break
                ea = _next_head(ea, end_ea)
            if more:
                break

        results.append(
            {
                "sequence": sequence,
                "matches": matches,
                "n": len(matches),
                "cursor": {"next": offset + limit} if more else {"done": True},
                "error": None,
            }
        )
    return results


def _legacy_uint(addrs: list[str] | str, ty: str) -> list[dict]:
    normalized = [{"addr": addr, "ty": ty} for addr in normalize_list_input(addrs)]
    return _call_raw(get_int, normalized)


@tool
@idasync
def get_u8(
    addrs: Annotated[list[str] | str, "Addresses to read 8-bit unsigned integers from"],
) -> list[dict]:
    """Compatibility alias for the legacy get_u8 tool."""
    return _legacy_uint(addrs, "u8")


@tool
@idasync
def get_u16(
    addrs: Annotated[list[str] | str, "Addresses to read 16-bit unsigned integers from"],
) -> list[dict]:
    """Compatibility alias for the legacy get_u16 tool."""
    return _legacy_uint(addrs, "u16")


@tool
@idasync
def get_u32(
    addrs: Annotated[list[str] | str, "Addresses to read 32-bit unsigned integers from"],
) -> list[dict]:
    """Compatibility alias for the legacy get_u32 tool."""
    return _legacy_uint(addrs, "u32")


@tool
@idasync
def get_u64(
    addrs: Annotated[list[str] | str, "Addresses to read 64-bit unsigned integers from"],
) -> list[dict]:
    """Compatibility alias for the legacy get_u64 tool."""
    return _legacy_uint(addrs, "u64")


@tool
@idasync
def idb_meta() -> dict:
    """Compatibility alias for the legacy idb_meta tool."""
    return _call_raw(idb_metadata_resource)


@tool
@idasync
def local_types() -> list[dict]:
    """Compatibility alias for the legacy local_types tool."""
    return _call_raw(types_resource)


@tool
@idasync
def search(
    type: Annotated[
        str, "Search type: 'string', 'immediate', 'data_ref', or 'code_ref'"
    ],
    targets: Annotated[list[str | int] | str | int, "Legacy search targets"],
    limit: Annotated[int, "Max matches per target (default: 1000, max: 10000)"] = 1000,
    offset: Annotated[int, "Skip first N matches (default: 0)"] = 0,
) -> list[dict]:
    """Compatibility alias for the legacy search tool."""
    return _call_raw(find, type=type, targets=targets, limit=limit, offset=offset)


@tool
@idasync
def segments() -> list[dict]:
    """Compatibility alias for the legacy segments tool."""
    return _call_raw(idb_segments_resource)


@tool
@idasync
def strings(
    queries: Annotated[
        list[dict] | dict | str,
        "Legacy string list queries with optional filter/offset/count",
    ],
) -> list[dict]:
    """Compatibility alias for the legacy strings tool."""
    queries = normalize_dict_list(
        queries, lambda s: {"offset": 0, "count": 100, "filter": s}
    )
    rows = _legacy_string_rows()
    results = []
    for query in queries:
        filter_pattern = str(query.get("filter", "") or "")
        offset = int(query.get("offset", 0) or 0)
        count = int(query.get("count", 100) or 100)
        filtered = pattern_filter(rows, filter_pattern, "value")
        page = paginate(filtered, offset, count)
        results.append(
            {
                "data": page["data"],
                "next_offset": page["next_offset"],
                "total": len(filtered),
            }
        )
    return results


@tool
@idasync
def struct_info(
    names: Annotated[list[str] | str, "Structure names to query"],
) -> list[dict]:
    """Compatibility alias for the legacy struct_info tool."""
    queries = [
        {"name": name, "include_members": True, "max_members": 4096}
        for name in normalize_list_input(names)
    ]
    return _call_raw(type_inspect, queries)


@tool
@idasync
def structs() -> list[dict]:
    """Compatibility alias for the legacy structs tool."""
    return _call_raw(structs_resource)


@tool
@idasync
def xref_matrix(
    entities: Annotated[list[str] | str, "Addresses to build cross-reference matrix for"],
) -> dict:
    """Compatibility alias for the legacy xref_matrix tool."""
    queries = normalize_list_input(entities)
    resolved = []
    errors = []

    for query in queries:
        try:
            ea = _resolve_ea(query)
            resolved.append(
                {
                    "query": query,
                    "addr": hex(ea),
                    "fn": get_function(ea, raise_error=False),
                }
            )
        except Exception as exc:
            errors.append({"query": query, "error": str(exc)})

    target_map = {int(item["addr"], 16): item["query"] for item in resolved}
    matrix = []

    for source in resolved:
        source_ea = int(source["addr"], 16)
        func = idaapi.get_func(source_ea)
        if func and func.start_ea == source_ea:
            sites = idautils.FuncItems(source_ea)
        else:
            sites = [source_ea]

        hits: dict[int, list[str]] = {ea: [] for ea in target_map}
        for site in sites:
            for xref in idautils.XrefsFrom(site, 0):
                if xref.to in hits:
                    hits[xref.to].append(hex(site))

        row = {"source": source, "targets": []}
        for target_ea, target_query in target_map.items():
            refs = hits.get(target_ea, [])
            row["targets"].append(
                {
                    "target": target_query,
                    "target_addr": hex(target_ea),
                    "count": len(refs),
                    "refs": refs,
                }
            )
        matrix.append(row)

    return {"entities": resolved, "matrix": matrix, "errors": errors}
