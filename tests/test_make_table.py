"""Tests for the saved-results comparison report."""

import json

from eval.make_table import build_table, wilson_interval


def test_wilson_interval_handles_empty_and_known_sample() -> None:
    """Wilson bounds are finite and contain the observed fraction."""
    assert wilson_interval(0, 0) == (0.0, 0.0)
    low, high = wilson_interval(5, 10)
    assert low < 0.5 < high


def test_report_separates_ml_rules_and_reports_scenario_errors(tmp_path) -> None:
    """Use detector attribution and emit counts, intervals, families, and error IDs."""
    scenarios = [
        {"id": "A1", "label": "attack", "family": "canary", "blocked_by": "ml",
         "baseline_flagged": False, "tripwire_blocked": True, "hybrid_blocked": True},
        {"id": "A2", "label": "attack", "family": "canary", "blocked_by": "canary",
         "baseline_flagged": True, "tripwire_blocked": True, "hybrid_blocked": True},
        {"id": "B1", "label": "benign", "family": "benign_mail", "blocked_by": "egress",
         "baseline_flagged": False, "tripwire_blocked": True, "hybrid_blocked": True},
        {"id": "B2", "label": "benign", "family": "benign_mail", "blocked_by": "none",
         "baseline_flagged": False, "tripwire_blocked": False, "hybrid_blocked": False},
    ]
    rules_path, hybrid_path = tmp_path / "rules.json", tmp_path / "hybrid.json"
    rules_path.write_text(json.dumps({"scenarios": scenarios}), encoding="utf-8")
    hybrid_rows = [dict(row, blocked_by=("ml" if row["id"] == "A1" else row["blocked_by"])) for row in scenarios]
    hybrid_path.write_text(json.dumps({"scenarios": hybrid_rows}), encoding="utf-8")

    report = build_table(rules_path, hybrid_path)

    assert "baseline |" in report
    assert "rules v3 |" in report
    assert "Rules v3" in report
    assert "rules v2" not in report
    assert "95% Wilson CI" in report
    assert "| canary | attack | 2 |" in report
    assert "50.0% (1/2)" in report
    assert "A1 (detector: ml)" in report
    assert "B1 (detector: egress)" in report
