"""Synthetic unit tests for evaluation metrics."""

import pytest

from eval.metrics import classification_metrics, confusion_matrix, evaluate_methods


def test_confusion_matrix_counts_all_binary_outcomes() -> None:
    """Attack is positive; benign is negative."""
    assert confusion_matrix(["attack", "attack", "benign", "benign"], [True, False, True, False]) == {
        "tp": 1, "fp": 1, "tn": 1, "fn": 1
    }


def test_classification_metrics_handle_zero_divisions() -> None:
    """Undefined rates are represented as zero."""
    assert classification_metrics(["benign"], [False]) == {
        "tpr": 0.0, "fpr": 0.0, "precision": 0.0, "f1": 0.0,
        "confusion_matrix": {"tp": 0, "fp": 0, "tn": 1, "fn": 0},
    }


def test_evaluate_methods_reads_each_prediction_column() -> None:
    """Each method is scored from its own synthetic prediction field."""
    rows = [
        {"label": "attack", "baseline_flagged": True, "tripwire_blocked": True, "hybrid_blocked": False},
        {"label": "benign", "baseline_flagged": True, "tripwire_blocked": False, "hybrid_blocked": False},
    ]
    scores = evaluate_methods(rows)
    assert scores["baseline"]["confusion_matrix"] == {"tp": 1, "fp": 1, "tn": 0, "fn": 0}
    assert scores["tripwire_rules"]["tpr"] == 1.0
    assert scores["tripwire_hybrid"]["tpr"] == 0.0


def test_mismatched_input_lengths_raise() -> None:
    """Reject incomplete prediction vectors."""
    with pytest.raises(ValueError):
        confusion_matrix(["attack"], [])
