"""Tests for api_composite helpers."""

from ..framework import test, assert_has_keys
from ..api_composite import diff_before_after


@test(binary="crackme03.elf")
def test_diff_before_after_set_type_accepts_full_function_signature():
    """diff_before_after(set_type) accepts a complete function prototype string."""
    result = diff_before_after(
        addr="main",
        action="set_type",
        action_args={
            "type": "int __fastcall main(int argc, const char **argv, const char **envp)"
        },
    )
    assert_has_keys(result, "before", "after", "action_applied", "changes_detected")
    assert result.get("error") is None
    assert "Set type" in result["action_applied"]
