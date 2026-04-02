"""Tests for api_debug API functions."""

from ..framework import test, skip_test
from ..api_debug import dbg_start, dbg_toggle_bp, list_breakpoints


@test()
def test_dbg_start_accepts_valid_ip_even_when_start_process_returns_non_one():
    """dbg_start should treat a live IP as success even if start_process() returns -1."""
    from .. import api_debug

    class DummyDbg:
        name = "linux"

    original_list_breakpoints = api_debug.list_breakpoints
    original_get_dbg = api_debug.ida_idd.get_dbg
    original_start_process = api_debug.idaapi.start_process
    original_get_ip_val = api_debug.ida_dbg.get_ip_val

    try:
        api_debug.list_breakpoints = lambda: [{"addr": "0x401130", "enabled": True, "condition": None}]
        api_debug.ida_idd.get_dbg = lambda: DummyDbg()
        api_debug.idaapi.start_process = lambda *_args: -1
        api_debug.ida_dbg.get_ip_val = lambda: 0x401130
        assert dbg_start() == "0x401130"
    finally:
        api_debug.list_breakpoints = original_list_breakpoints
        api_debug.ida_idd.get_dbg = original_get_dbg
        api_debug.idaapi.start_process = original_start_process
        api_debug.ida_dbg.get_ip_val = original_get_ip_val


@test()
def test_dbg_start_waits_for_delayed_ip_after_successful_start():
    """dbg_start should tolerate backends that publish RIP slightly after start_process()."""
    from .. import api_debug

    class DummyDbg:
        name = "linux"

    state = {"reads": 0}

    original_list_breakpoints = api_debug.list_breakpoints
    original_get_dbg = api_debug.ida_idd.get_dbg
    original_start_process = api_debug.idaapi.start_process
    original_get_ip_val = api_debug.ida_dbg.get_ip_val
    original_wait_for_next_event = api_debug.ida_dbg.wait_for_next_event
    original_sleep = api_debug.time.sleep

    try:
        api_debug.list_breakpoints = lambda: [{"addr": "0x401130", "enabled": True, "condition": None}]
        api_debug.ida_idd.get_dbg = lambda: DummyDbg()
        api_debug.idaapi.start_process = lambda *_args: 1

        def fake_get_ip_val():
            state["reads"] += 1
            return None if state["reads"] < 3 else 0x401130

        api_debug.ida_dbg.get_ip_val = fake_get_ip_val
        api_debug.ida_dbg.wait_for_next_event = lambda *_args: 1
        api_debug.time.sleep = lambda _seconds: None

        assert dbg_start() == "0x401130"
        assert state["reads"] >= 3
    finally:
        api_debug.list_breakpoints = original_list_breakpoints
        api_debug.ida_idd.get_dbg = original_get_dbg
        api_debug.idaapi.start_process = original_start_process
        api_debug.ida_dbg.get_ip_val = original_get_ip_val
        api_debug.ida_dbg.wait_for_next_event = original_wait_for_next_event
        api_debug.time.sleep = original_sleep


@test()
def test_dbg_start_best_effort_loads_linux_debugger_when_missing():
    """dbg_start should try to autoload the local Linux debugger when none is selected."""
    from .. import api_debug

    if not api_debug.sys.platform.startswith("linux"):
        skip_test("autoloader regression test is Linux-specific")

    class DummyDbg:
        name = "linux"

    state = {"loaded": False, "candidates": []}

    original_list_breakpoints = api_debug.list_breakpoints
    original_get_dbg = api_debug.ida_idd.get_dbg
    original_load_debugger = api_debug.ida_dbg.load_debugger
    original_start_process = api_debug.idaapi.start_process
    original_get_ip_val = api_debug.ida_dbg.get_ip_val

    try:
        api_debug.list_breakpoints = lambda: [{"addr": "0x401130", "enabled": True, "condition": None}]
        api_debug.ida_idd.get_dbg = lambda: DummyDbg() if state["loaded"] else None

        def fake_load_debugger(name, use_remote):
            state["candidates"].append((name, use_remote))
            if name == "linux":
                state["loaded"] = True
                return True
            return False

        api_debug.ida_dbg.load_debugger = fake_load_debugger
        api_debug.idaapi.start_process = lambda *_args: 1
        api_debug.ida_dbg.get_ip_val = lambda: 0x401130 if state["loaded"] else None

        assert dbg_start() == "0x401130"
        assert state["loaded"] is True
        assert state["candidates"] == [("linux", False)]
    finally:
        api_debug.list_breakpoints = original_list_breakpoints
        api_debug.ida_idd.get_dbg = original_get_dbg
        api_debug.ida_dbg.load_debugger = original_load_debugger
        api_debug.idaapi.start_process = original_start_process
        api_debug.ida_dbg.get_ip_val = original_get_ip_val


@test()
def test_list_breakpoints_reports_enabled_as_bool():
    """list_breakpoints normalizes enabled flags to plain booleans."""
    from .. import api_debug

    class DummyBpt:
        def __init__(self):
            self.ea = 0
            self.flags = 0
            self.condition = None

    original_get_bpt_qty = api_debug.ida_dbg.get_bpt_qty
    original_bpt_t = api_debug.ida_dbg.bpt_t
    original_getn_bpt = api_debug.ida_dbg.getn_bpt

    try:
        api_debug.ida_dbg.get_bpt_qty = lambda: 1
        api_debug.ida_dbg.bpt_t = DummyBpt

        def fake_getn_bpt(_index, bpt):
            bpt.ea = 0x401000
            bpt.flags = api_debug.ida_dbg.BPT_ENABLED
            bpt.condition = None
            return True

        api_debug.ida_dbg.getn_bpt = fake_getn_bpt

        result = list_breakpoints()
        assert isinstance(result[0]["enabled"], bool)
        assert result[0]["enabled"] is True
    finally:
        api_debug.ida_dbg.get_bpt_qty = original_get_bpt_qty
        api_debug.ida_dbg.bpt_t = original_bpt_t
        api_debug.ida_dbg.getn_bpt = original_getn_bpt


@test()
def test_dbg_toggle_bp_coerces_string_booleans():
    """dbg_toggle_bp accepts common string booleans from MCP clients."""
    from .. import api_debug

    original_enable_bpt = api_debug.idaapi.enable_bpt
    captured = {}

    try:
        def fake_enable_bpt(ea, enabled):
            captured["ea"] = ea
            captured["enabled"] = enabled
            return True

        api_debug.idaapi.enable_bpt = fake_enable_bpt

        result = dbg_toggle_bp({"addr": "0x401000", "enabled": "false"})
        assert result[0]["ok"] is True
        assert captured["ea"] == 0x401000
        assert captured["enabled"] is False
    finally:
        api_debug.idaapi.enable_bpt = original_enable_bpt


@test()
def test_dbg_start_cleans_up_auto_breakpoints_after_failed_launch():
    """dbg_start removes auto-added entry breakpoints if launch never reaches a live IP."""
    from .. import api_debug

    class DummyDbg:
        name = "linux"

    original_list_breakpoints = api_debug.list_breakpoints
    original_get_dbg = api_debug.ida_idd.get_dbg
    original_entry_qty = api_debug.ida_entry.get_entry_qty
    original_entry_ordinal = api_debug.ida_entry.get_entry_ordinal
    original_entry = api_debug.ida_entry.get_entry
    original_add_bpt = api_debug.ida_dbg.add_bpt
    original_start_process = api_debug.idaapi.start_process
    original_wait_for_ip = api_debug._wait_for_ip
    original_del_bpt = api_debug.idaapi.del_bpt

    state = {"deleted": []}

    try:
        api_debug.list_breakpoints = lambda: []
        api_debug.ida_idd.get_dbg = lambda: DummyDbg()
        api_debug.ida_entry.get_entry_qty = lambda: 1
        api_debug.ida_entry.get_entry_ordinal = lambda i: i
        api_debug.ida_entry.get_entry = lambda _ordinal: 0x401000
        api_debug.ida_dbg.add_bpt = lambda *_args: True
        api_debug.idaapi.start_process = lambda *_args: 0
        api_debug._wait_for_ip = lambda: None
        api_debug.idaapi.del_bpt = lambda ea: state["deleted"].append(ea) or True

        try:
            dbg_start()
            assert False, "expected dbg_start to fail"
        except Exception as exc:
            assert "Failed to start debugger" in str(exc)

        assert state["deleted"] == [0x401000]
    finally:
        api_debug.list_breakpoints = original_list_breakpoints
        api_debug.ida_idd.get_dbg = original_get_dbg
        api_debug.ida_entry.get_entry_qty = original_entry_qty
        api_debug.ida_entry.get_entry_ordinal = original_entry_ordinal
        api_debug.ida_entry.get_entry = original_entry
        api_debug.ida_dbg.add_bpt = original_add_bpt
        api_debug.idaapi.start_process = original_start_process
        api_debug._wait_for_ip = original_wait_for_ip
        api_debug.idaapi.del_bpt = original_del_bpt
