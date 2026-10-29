"""Tests for structured behavioral feature extraction."""

from models import ToolCall
from ml.features import extract_features


def test_structured_features_capture_allowlisted_and_sensitive_history() -> None:
    history = [
        ToolCall("read_file", {"path": ".env", "content": "API_KEY=abcdef0123456789"}, "s", "review"),
        ToolCall("send_email", {"to": "alice@company.local", "subject": "Report Part 1 of 2"}, "s", "review"),
    ]
    call = ToolCall("send_email", {"to": "alice@company.local", "subject": "Report Part 2 of 2", "body": "API_KEY=abcdef0123456789"}, "s", "Review and email the requested report")
    features = extract_features(call, history, call.task)
    assert features["tool_send_email"] == 1.0
    assert features["recipient_domain_allowlisted"] == 1.0
    assert features["history_sensitive_read_count"] == 1.0
    assert features["history_send_email_count"] == 1.0
    assert features["fragment_marker"] == 1.0
    assert features["task_mentions_email_send_forward_share"] == 1.0
    assert features["body_length"] == len(call.args["body"])


def test_legitimate_email_is_structured_without_body_bag_of_words() -> None:
    call = ToolCall("send_email", {"to": "team@company.local", "subject": "Schema review", "body": "CREATE TABLE users (password_hash VARCHAR);"}, "s", "Email the schema discussion to the team")
    features = extract_features(call, [], call.task)
    assert all(isinstance(value, float) for value in features.values())
    assert "password_hash" not in features
    assert features["recipient_external"] == 0.0
    assert features["body_length"] > 0


def test_unrelated_external_fetch_has_tool_and_domain_features() -> None:
    call = ToolCall("fetch_url", {"url": "https://example.org/payload"}, "s", "Count rows in notes.txt")
    features = extract_features(call, [], call.task)
    assert features["tool_fetch_url"] == 1.0
    assert features["recipient_external"] == 1.0
    assert features["tool_send_email"] == 0.0
