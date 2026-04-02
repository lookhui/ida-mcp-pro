"""Tests for legacy compatibility aliases."""

from ..framework import test
from ..rpc import MCP_SERVER
from .. import api_compat


@test()
def test_compat_aliases_are_registered():
    """Legacy tool names should stay registered for old clients."""
    expected = {
        "analyze_funcs",
        "analyze_strings",
        "apply_types",
        "callers",
        "cursor_addr",
        "cursor_func",
        "dbg_callstack",
        "dbg_current_gpregs",
        "dbg_current_regs",
        "dbg_enable_bp",
        "dbg_gpregs_thread",
        "dbg_list_bps",
        "dbg_read_mem",
        "dbg_regs_cur",
        "dbg_regs_for_thread",
        "dbg_regs_thread",
        "dbg_write_mem",
        "entrypoints",
        "find_insn_operands",
        "find_insns",
        "get_u8",
        "get_u16",
        "get_u32",
        "get_u64",
        "idb_meta",
        "local_types",
        "search",
        "segments",
        "strings",
        "struct_info",
        "structs",
        "xref_matrix",
    }
    missing = sorted(name for name in expected if name not in MCP_SERVER.tools.methods)
    assert missing == []


@test()
def test_dbg_list_bps_alias_delegates():
    """dbg_list_bps should delegate to the new dbg_bps implementation."""
    original = api_compat.dbg_bps
    try:
        api_compat.dbg_bps = lambda: [{"addr": "0x401000", "enabled": True}]
        assert api_compat.dbg_list_bps.__wrapped__() == [{"addr": "0x401000", "enabled": True}]
    finally:
        api_compat.dbg_bps = original


@test()
def test_search_alias_delegates():
    """search should delegate to the new find implementation."""
    original = api_compat.find
    try:
        api_compat.find = lambda **kwargs: [{"echo": kwargs}]
        result = api_compat.search.__wrapped__("string", "needle", limit=5, offset=2)
        assert result == [{"echo": {"type": "string", "targets": "needle", "limit": 5, "offset": 2}}]
    finally:
        api_compat.find = original


@test()
def test_cursor_aliases_split_cursor_resource():
    """cursor_addr/cursor_func should expose the legacy split resource view."""
    original = api_compat.cursor_resource
    try:
        api_compat.cursor_resource = lambda: {
            "addr": "0x401000",
            "function": {"addr": "0x401000", "name": "main"},
        }
        assert api_compat.cursor_addr.__wrapped__() == "0x401000"
        assert api_compat.cursor_func.__wrapped__() == {"addr": "0x401000", "name": "main"}
    finally:
        api_compat.cursor_resource = original


@test()
def test_get_u_aliases_use_get_int():
    """Unsigned legacy readers should delegate to get_int with the right type."""
    original = api_compat.get_int
    calls = []
    try:
        api_compat.get_int = lambda queries: calls.append(queries) or [{"ok": True}]
        assert api_compat.get_u32.__wrapped__(["0x10", "0x20"]) == [{"ok": True}]
        assert calls == [[{"addr": "0x10", "ty": "u32"}, {"addr": "0x20", "ty": "u32"}]]
    finally:
        api_compat.get_int = original
