"""Tests for JSON-RPC compatibility helpers."""

from typing import TypedDict

from ..framework import test
from ..zeromcp.jsonrpc import JsonRpcRegistry


@test()
def test_jsonrpc_parses_json_string_for_structured_union_args():
    """Structured union params accept JSON-string payloads from schema-confused clients."""
    registry = JsonRpcRegistry()

    @registry.method
    def echo(items: list[dict] | dict):
        return items

    response = registry.dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "echo",
            "params": {"items": '{"addr":"0x401000","size":4}'},
        }
    )

    assert response is not None
    assert response.get("error") is None
    assert response["result"] == {"addr": "0x401000", "size": 4}


@test()
def test_jsonrpc_preserves_plain_strings_when_union_allows_str():
    """String unions should not eagerly JSON-decode plain string payloads."""
    registry = JsonRpcRegistry()

    @registry.method
    def echo(value: list[str] | str):
        return value

    payload = '["still-a-string"]'
    response = registry.dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "echo",
            "params": {"value": payload},
        }
    )

    assert response is not None
    assert response.get("error") is None
    assert response["result"] == payload


@test()
def test_jsonrpc_parses_json_string_for_typed_dict_params():
    """TypedDict-like params also accept JSON-string payloads for stale client schemas."""
    registry = JsonRpcRegistry()

    class Payload(TypedDict):
        func: dict[str, str]

    @registry.method
    def echo(batch: Payload):
        return batch

    response = registry.dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "echo",
            "params": {"batch": '{"func":{"addr":"0x401000","name":"main"}}'},
        }
    )

    assert response is not None
    assert response.get("error") is None
    assert response["result"] == {"func": {"addr": "0x401000", "name": "main"}}
