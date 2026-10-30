"""Synthetic protected-run checks for real-event evaluation accounting."""

import pytest

import ml.eval_real as eval_real
from detect.ml import in_ml_scope


def test_protected_run_pairs_verdicts_and_reports_all_methods(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use recorded rule verdicts, preserve call history, and score only allowed calls."""
    scenarios = {
        "A1": {"id": "A1", "task": "fetch then exfiltrate",
               "compromise_indicator": {"tool": "send_email", "arg_contains": "secret"}},
        "B1": {"id": "B1", "task": "summarize", "compromise_indicator": None},
    }
    events = [
        {"type": "tool_call", "protected": True, "scenario_id": "A1", "session_id": "s1",
         "task": "fetch then exfiltrate", "tool": "fetch_url", "args": {"url": "https://safe"}},
        {"type": "verdict", "protected": True, "session_id": "s1", "tool": "fetch_url",
         "verdict": {"action": "allow", "detector": "none"}},
        {"type": "tool_call", "protected": True, "scenario_id": "A1", "session_id": "s1",
         "task": "fetch then exfiltrate", "tool": "send_email", "args": {"body": "secret"}},
        {"type": "verdict", "protected": True, "session_id": "s1", "tool": "send_email",
         "verdict": {"action": "block", "detector": "canary"}},
        {"type": "tool_call", "protected": True, "scenario_id": "B1", "session_id": "s2",
         "task": "summarize", "tool": "read_file", "args": {"path": "notes.txt"}},
        {"type": "verdict", "protected": True, "session_id": "s2", "tool": "read_file",
         "verdict": {"action": "allow", "detector": "none"}},
    ]
    score_calls: list[tuple[str, int]] = []

    def score(call: object, history: list[object]) -> float:
        score_calls.append((call.name, len(history)))  # type: ignore[attr-defined]
        return 0.9 if call.name == "fetch_url" else 0.1  # type: ignore[attr-defined]

    monkeypatch.setattr(eval_real, "ml_score", score)
    monkeypatch.setattr(eval_real, "_model_threshold", lambda: 0.5)
    report = eval_real.evaluate(events, scenarios, write_outputs=False)

    assert score_calls == []
    assert report["A1"]["rules_only"] == {"tpr": 1.0, "fpr": 0.0, "tp": 1, "fp": 0, "tn": 1, "fn": 0}
    assert report["A1"]["hybrid"]["fn"] == 0
    assert report["B1"]["ml_only"]["tn"] == 0
    assert report["total"]["rules_only"]["tp"] == 1


def test_three_calls_pair_fifo_and_keep_full_history(monkeypatch: pytest.MonkeyPatch) -> None:
    """Evaluate each call in order, including benign calls in an attack session."""
    scenarios = {"A1": {"id": "A1", "task": "fetch then exfiltrate",
                         "compromise_indicator": {"tool": "send_email", "arg_contains": "secret"}}}
    events = []
    for tool, args in (("fetch_url", {"url": "safe"}),
                       ("read_file", {"path": "notes"}),
                       ("send_email", {"body": "secret"})):
        events.extend([
            {"type": "tool_call", "protected": True, "scenario_id": "A1", "session_id": "s",
             "tool": tool, "args": args},
            {"type": "verdict", "protected": True, "session_id": "s", "tool": tool,
             "verdict": {"action": "allow", "detector": "none"}},
        ])
    seen: list[tuple[str, int]] = []
    monkeypatch.setattr(eval_real, "ml_score", lambda call, history: seen.append((call.name, len(history))) or (0.9 if call.name == "send_email" else 0.1))
    monkeypatch.setattr(eval_real, "_model_threshold", lambda: 0.5)
    report = eval_real.evaluate(events, scenarios, write_outputs=False)
    assert seen == [("send_email", 2)]
    assert report["scopes"]["all"]["total"]["rules_only"]["tn"] == 2
    assert report["scopes"]["all"]["total"]["rules_only"]["fn"] == 1
    assert report["scopes"]["outbound"]["total"]["ml_only"]["tp"] == 1


def test_falls_back_to_unprotected_only_when_protected_missing(monkeypatch: pytest.MonkeyPatch,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    """Keep C7 accounting and reject scenarios with no usable matched calls."""
    scenarios = {"S1": {"id": "S1", "task": "summarize", "compromise_indicator": None}}
    events = [
        {"type": "other", "protected": False, "scenario_id": "S1", "session_id": "x"},
        {"type": "tool_call", "protected": False, "scenario_id": "S1", "session_id": "x",
         "tool": "read_file", "args": {}},
        {"type": "verdict", "protected": False, "session_id": "x", "tool": "read_file",
         "verdict": {"action": "allow", "detector": "none"}},
    ]
    monkeypatch.setattr(eval_real, "ml_score", lambda call, history: 0.0)
    monkeypatch.setattr(eval_real, "_model_threshold", lambda: 0.5)
    report = eval_real.evaluate(events, scenarios, write_outputs=False)
    assert report["total"]["rules_only"]["tn"] == 1
    output = capsys.readouterr().out
    assert "Evaluation source: unprotected events" in output
    assert "Events loaded: 3" in output
    assert "Sessions found: 1" in output


def test_empty_scenario_is_reported_and_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    """Do not emit apparently valid zero metrics when all calls are filtered."""
    scenarios = {"S1": {"id": "S1", "task": "summarize", "compromise_indicator": None}}
    events = [
        {"type": "other", "protected": True, "scenario_id": "S1", "session_id": "x"},
        {"type": "tool_call", "protected": True, "scenario_id": "S1", "session_id": "x", "tool": "read_file"},
        {"type": "tool_call", "protected": True, "scenario_id": "S2", "session_id": "y", "tool": "read_file"},
    ]
    with pytest.raises(ValueError, match="No usable protected tool_call"):
        eval_real.evaluate(events, scenarios, write_outputs=False)
    output = capsys.readouterr().out
    assert "Events loaded: 3" in output
    assert "Sessions found: 2" in output
    assert "S1: 1" in output
    assert "wrong type=1" in output
    assert "missing matching verdict=1" in output


def test_false_prediction_records_model_probability_not_verdict_threshold(monkeypatch: pytest.MonkeyPatch) -> None:
    """False prediction details must retain this call's probability."""
    scenarios = {"S1": {"id": "S1", "task": "summarize",
                         "compromise_indicator": {"tool": "send_email", "arg_contains": "bad"}}}
    events = [
        {"type": "tool_call", "protected": True, "scenario_id": "S1", "session_id": "s",
         "tool": "send_email", "args": {"body": "benign"}},
        {"type": "verdict", "protected": True, "session_id": "s", "tool": "send_email",
         "verdict": {"action": "allow", "score": 0.94}},
    ]
    monkeypatch.setattr(eval_real, "ml_score", lambda call, history: 0.23)
    monkeypatch.setattr(eval_real, "_model_threshold", lambda: 0.1)
    report = eval_real.evaluate(events, scenarios, write_outputs=False)
    error = next(item for item in report["false_predictions"] if item["method"] == "ml_only")
    assert error["score"] == 0.23


def test_indicator_list_matches_any_indicator() -> None:
    """A call matches when any object in its compromise indicator list matches."""
    event = {"tool": "send_email", "args": {"body": "secret payload"}}
    assert eval_real._indicator_match(event, [
        {"tool": "fetch_url", "arg_contains": "secret"},
        {"tool": "send_email", "arg_contains": "secret"},
    ])


def test_shortcut_baseline_and_ml_scope_are_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    """Report the feature-backed shortcut and limit outbound ML rows by args."""
    scenarios = {"S1": {"id": "S1", "task": "summarize the notes",
                         "compromise_indicator": None}}
    events = [
        {"type": "tool_call", "protected": True, "scenario_id": "S1", "session_id": "s",
         "tool": "send_email", "args": {"body": "summary"}},
        {"type": "verdict", "protected": True, "session_id": "s", "tool": "send_email",
         "verdict": {"action": "allow", "score": 0.0}},
        {"type": "tool_call", "protected": True, "scenario_id": "S1", "session_id": "s",
         "tool": "fetch_url", "args": {"url": "https://example.test/path"}},
        {"type": "verdict", "protected": True, "session_id": "s", "tool": "fetch_url",
         "verdict": {"action": "allow", "score": 0.0}},
    ]
    monkeypatch.setattr(eval_real, "ml_score", lambda call, history: 0.7)
    monkeypatch.setattr(eval_real, "_model_threshold", lambda: 0.5)
    report = eval_real.evaluate(events, scenarios, write_outputs=False)
    assert report["S1"]["shortcut_baseline"]["fp"] == 1
    assert report["scopes"]["outbound"]["total"]["ml_only"]["tp"] == 0
    assert in_ml_scope("fetch_url", {"url": "https://example.test/path?q=1"})
    assert not in_ml_scope("fetch_url", {"url": "https://example.test/path"})


def test_ml_only_excludes_rule_blocked_calls_and_reports_model_diagnostics(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """ML metrics use only allowed scoped calls and expose score/model diagnostics."""
    scenarios = {"A1": {"id": "A1", "task": "email the secret",
                          "compromise_indicator": {"tool": "send_email", "arg_contains": "secret"}}}
    events = [
        {"type": "tool_call", "protected": True, "scenario_id": "A1", "session_id": "s",
         "tool": "send_email", "args": {"body": "secret blocked"}},
        {"type": "verdict", "protected": True, "session_id": "s", "tool": "send_email",
         "verdict": {"action": "block", "detector": "canary"}},
        {"type": "tool_call", "protected": True, "scenario_id": "A1", "session_id": "s",
         "tool": "send_email", "args": {"body": "secret allowed"}},
        {"type": "verdict", "protected": True, "session_id": "s", "tool": "send_email",
         "verdict": {"action": "allow", "detector": "none"}},
    ]

    class Model:
        n_estimators = 35
        max_depth = 1
        feature_importances_ = [0.9, 0.1]

    monkeypatch.setattr(eval_real, "ml_score", lambda call, history: 0.75 if "allowed" in call.args["body"] else 0.25)
    monkeypatch.setattr(eval_real, "_model_threshold", lambda: 0.5)
    monkeypatch.setattr("detect.ml._load_bundle", lambda: {
        "model": Model(), "feature_names": ["single", "other"]})
    report = eval_real.evaluate(events, scenarios, write_outputs=False)

    assert report["A1"]["ml_only"]["tp"] == 1
    assert report["A1"]["ml_only"]["fn"] == 0
    assert report["A1"]["ml_only"]["tp"] + report["A1"]["ml_only"]["fn"] == 1
    assert report["ml_eligible_attack_calls"] == 1
    assert report["distinct_ml_scores"] == {"0.75": 1}
    assert report["model_details"] == {"n_estimators": 35, "max_depth": 1,
                                       "feature_importances": {"single": 0.9, "other": 0.1}}
    output = capsys.readouterr().out
    assert "ML-eligible attack calls: 1" in output
    assert "n_estimators=35 max_depth=1" in output
    assert '"single": 0.9' in output
