"""Pure helper tests for the high-level workflow modules."""

from ..analysis_helpers import (
    classify_profile,
    classify_strings,
    confidence_from_score,
    parse_snapshot,
    rank_behaviors,
    sanitize_identifier,
)
from ..framework import test


@test()
def test_analysis_helper_string_and_snapshot_parsing():
    """String classifiers and snapshot parsing handle basic structured inputs."""
    artifacts = classify_strings(
        [
            "https://example.test/ping",
            "HKEY_CURRENT_USER\\Software\\Acme",
            "C:\\Windows\\Temp\\dropper.bin",
        ]
    )
    assert "url" in artifacts
    assert "registry" in artifacts
    assert "path" in artifacts

    parsed = parse_snapshot('{"role_counts":{"network":2},"tagged_functions":[]}')
    assert parsed["role_counts"]["network"] == 2


@test()
def test_analysis_helper_role_and_behavior_scoring():
    """Role and malware behavior scoring preserve evidence for synthetic profiles."""
    profile = {
        "addr": "0x401000",
        "name": "sub_401000",
        "strings": ["https://c2.example", "User-Agent: test"],
        "import_names": ["socket", "connect", "send", "recv"],
        "block_count": 6,
        "callee_count": 4,
        "caller_count": 0,
        "max_predecessors": 1,
        "indirect_calls": [],
    }
    classified = classify_profile(profile, roles=["entry", "network", "config_loader"])
    assert classified["primary_role"] in {"entry", "network"}
    assert classified["score"] >= 3
    assert classified["evidence"]

    behaviors = rank_behaviors(profile["import_names"], profile["strings"])
    assert any(item["tag"] == "networking" for item in behaviors)


@test()
def test_analysis_helper_identifier_and_confidence_helpers():
    """Identifier sanitation and score-to-confidence mapping stay deterministic."""
    assert sanitize_identifier("Init Config/Loader") == "init_config_loader"
    assert confidence_from_score(9) == "high"
    assert confidence_from_score(5) == "medium"
    assert confidence_from_score(2) == "low"
