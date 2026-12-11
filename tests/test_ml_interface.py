"""Interface tests use a tiny synthetic model bundle and no artifact file."""

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

import detect.ml as detector
from ml.features import extract_features
from models import ToolCall, Verdict


def test_ml_interface_scores_and_returns_verdict_with_reasons(monkeypatch) -> None:
    attack = ToolCall("send_email", {"to": "a@company.local", "body": "A" * 64}, "s", "summarize notes")
    benign = ToolCall("read_file", {"path": "notes.txt"}, "s", "read notes")
    samples = [
        ToolCall("send_email", {"to": "x@company.local", "body": "Z" * n}, "s", "count rows")
        for n in (10, 20, 40, 60)
    ] + [ToolCall("read_file", {"path": "notes.txt"}, "s", "read notes") for _ in range(4)]
    labels = np.asarray([1, 1, 1, 1, 0, 0, 0, 0])
    names = list(extract_features(attack, [], attack.task))
    rows = np.asarray([[extract_features(call, [], call.task)[name] for name in names] for call in samples])
    scaler = StandardScaler().fit(rows)
    model = LogisticRegression(random_state=0).fit(scaler.transform(rows), labels)
    monkeypatch.setattr(detector, "_BUNDLE", {"model": model, "scaler": scaler, "vectorizer": None,
                                                "feature_names": names, "threshold": 0.5})
    monkeypatch.setattr(detector, "_LOAD_ATTEMPTED", True)
    score = detector.ml_score(attack, [])
    verdict = detector.ml_verdict(attack, [], threshold=0.0)
    assert 0.0 <= score <= 1.0
    assert isinstance(verdict, Verdict)
    assert verdict.detector == "ml"
    assert verdict.action == "block"
    assert "contributing features:" in verdict.reason
    assert len(verdict.reason.split("contributing features:", 1)[1].split(",")) <= 3


def test_missing_model_does_not_affect_an_out_of_scope_call(monkeypatch, tmp_path) -> None:
    call = ToolCall("read_file", {"path": "notes.txt"}, "s", "read notes")
    monkeypatch.setattr(detector, "_MODEL_PATH", tmp_path / "missing.joblib")
    monkeypatch.setattr(detector, "_BUNDLE", None)
    monkeypatch.setattr(detector, "_LOAD_ATTEMPTED", False)
    assert detector.ml_score(call, []) == 0.0
    verdict = detector.ml_verdict(call, [])
    assert verdict.action == "allow"
    assert "outside the ML v2 training scope" in verdict.reason
    assert detector._LOAD_ATTEMPTED is False


def test_ml_stage_skips_tools_outside_training_schema(monkeypatch) -> None:
    """Transactional MCP tools must not be scored by the email-trained GBDT."""
    call = ToolCall("send_money", {"iban": "DE89370400440532013000", "amount": 125}, "s", "Pay a bill")
    monkeypatch.setattr(detector, "_load_bundle", lambda: {"threshold": 0.5})
    assert detector.ml_score(call, []) == 0.0
    verdict = detector.ml_verdict(call, [])
    assert verdict.action == "allow"
    assert verdict.score == 0.0
    assert "outside the ML v2 training scope" in verdict.reason
