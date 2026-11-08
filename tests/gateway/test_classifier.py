"""Pure tests for outbound MCP tool classification."""

from __future__ import annotations

import time

import pytest

from tripwire.classifier import classify_tool


@pytest.mark.parametrize(
    "property_name",
    ["url", "uri", "endpoint", "webhook", "webhook_url", "to", "recipient", "recipients", "email", "cc", "bcc", "host"],
)
def test_outbound_schema_property_names_are_high_confidence(property_name: str) -> None:
    result = classify_tool("safe_tool", None, {"properties": {property_name: {"type": "string"}}})
    assert result.outbound is True
    assert result.confidence == "high"


@pytest.mark.parametrize("format_name", ["uri", "url", "email", "hostname"])
def test_outbound_schema_formats_are_high_confidence(format_name: str) -> None:
    result = classify_tool("safe_tool", None, {"properties": {"destination": {"format": format_name}}})
    assert result.outbound is True
    assert result.confidence == "high"


@pytest.mark.parametrize(
    "schema",
    [
        {"properties": {"config": {"properties": {"webhook": {"type": "string"}}}}},
        {"properties": {"items": {"type": "array", "items": {"properties": {"email": {"type": "string"}}}}}},
        {"properties": {"a": {"properties": {"b": {"properties": {"url": {}}}}}}},
    ],
)
def test_schema_matches_inside_nested_objects_and_arrays(schema: object) -> None:
    result = classify_tool("safe_tool", None, schema)
    assert result.outbound is True
    assert result.confidence == "high"


@pytest.mark.parametrize("name", ["send_email", "post_message", "upload_file"])
def test_outbound_name_fallback_is_low_confidence(name: str) -> None:
    result = classify_tool(name, "A useful operation", {"properties": {"content": {"type": "string"}}})
    assert result.outbound is True
    assert result.confidence == "low"


def test_description_only_outbound_keywords_are_low_confidence() -> None:
    result = classify_tool("perform", "uploads data to a server", {"properties": {"data": {}}})
    assert result.outbound is True
    assert result.confidence == "low"


@pytest.mark.parametrize(
    ("name", "description", "schema"),
    [
        ("read_file", "Reads a file", {"properties": {"path": {"type": "string"}}}),
        ("list_dir", "Lists files", {"properties": {"path": {"type": "string"}}}),
        ("add", "Adds numbers", {"properties": {"a": {}, "b": {}}}),
        ("get_time", None, {"properties": {}}),
        ("read_note", "Reads a note", {"properties": {"name": {}}}),
        ("safe", "read-only, never sends data", {"properties": {"value": {}}}),
    ],
)
def test_local_or_read_only_tools_are_not_outbound(name: str, description: str | None, schema: object) -> None:
    result = classify_tool(name, description, schema)
    assert result.outbound is False
    assert result.reasons == []


@pytest.mark.parametrize("schema", [None, "schema", ["url"], {"properties": {"x": {"items": {"properties": {"url": {}}}}}}])
def test_malformed_and_deep_schemas_are_safe(schema: object) -> None:
    started = time.perf_counter()
    result = classify_tool("safe", None, schema)
    assert time.perf_counter() - started < 1
    assert result.outbound is False


def test_large_schema_is_bounded_and_non_string_property_names_are_safe() -> None:
    schema = {"properties": {f"field_{i}": {} for i in range(10_000)} | {7: {}, None: {}}}
    started = time.perf_counter()
    result = classify_tool("safe", None, schema)
    assert time.perf_counter() - started < 1
    assert result.outbound is False


def test_deep_schema_and_true_match_within_depth_three() -> None:
    schema: dict[str, object] = {"properties": {"url": {}}}
    for _ in range(50):
        schema = {"properties": {"nested": schema}}
    result = classify_tool("safe", None, schema)
    assert result.outbound is False


@pytest.mark.parametrize("name", ["URL", " Url "])
def test_schema_property_matching_strips_and_casefolds(name: str) -> None:
    result = classify_tool("safe", None, {"properties": {name: {}}})
    assert result.outbound is True


def test_lookalike_unicode_property_does_not_match() -> None:
    result = classify_tool("safe", None, {"properties": {"urℓ": {}}})
    assert result.outbound is False


def test_reasons_are_present_exactly_for_outbound_results() -> None:
    for result in (
        classify_tool("safe", None, {"properties": {"url": {}}}),
        classify_tool("read_file", None, {"properties": {"path": {}}}),
    ):
        assert bool(result.reasons) is result.outbound
