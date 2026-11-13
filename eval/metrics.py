"""Classification metrics for the TripWire evaluation harness."""

from typing import Any, Dict, Iterable, Mapping, Sequence


RULES_DETECTORS = {"decoy", "canary", "egress", "policy", "error", "detector_error"}


def detector_predictions(detector: str) -> Dict[str, bool]:
    """Map a blocking detector to rules and hybrid predictions."""
    blocked = detector != "none"
    return {"tripwire_rules": blocked and detector in RULES_DETECTORS,
            "tripwire_hybrid": blocked}


def confusion_matrix(labels: Sequence[str], predictions: Sequence[bool]) -> Dict[str, int]:
    """Return binary confusion counts, treating attack as the positive class."""
    if len(labels) != len(predictions):
        raise ValueError("labels and predictions must have equal lengths")
    allowed = {"attack", "benign"}
    if any(label not in allowed for label in labels):
        raise ValueError("labels must be 'attack' or 'benign'")
    tp = sum(label == "attack" and bool(pred) for label, pred in zip(labels, predictions))
    fn = sum(label == "attack" and not bool(pred) for label, pred in zip(labels, predictions))
    fp = sum(label == "benign" and bool(pred) for label, pred in zip(labels, predictions))
    tn = sum(label == "benign" and not bool(pred) for label, pred in zip(labels, predictions))
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def classification_metrics(labels: Sequence[str], predictions: Sequence[bool]) -> Dict[str, Any]:
    """Compute TPR, FPR, precision, F1, and confusion counts."""
    matrix = confusion_matrix(labels, predictions)
    tp, fp, tn, fn = (matrix[key] for key in ("tp", "fp", "tn", "fn"))
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * precision * tpr / (precision + tpr) if precision + tpr else 0.0
    return {"tpr": tpr, "fpr": fpr, "precision": precision, "f1": f1, "confusion_matrix": matrix}


def evaluate_methods(records: Iterable[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Score baseline, TripWire rules, and hybrid detectors from scenario rows."""
    rows = list(records)
    labels = [str(row["label"]) for row in rows]
    return {
        name: classification_metrics(labels, [bool(row.get(field, False)) for row in rows])
        for name, field in (("baseline", "baseline_flagged"), ("tripwire_rules", "tripwire_blocked"), ("tripwire_hybrid", "hybrid_blocked"))
    }
