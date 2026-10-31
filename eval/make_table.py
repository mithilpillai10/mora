"""Build a compact comparison report from saved scenario evaluation JSON."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from eval.metrics import detector_predictions


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Return the two-sided Wilson score interval for a binomial proportion."""
    if total <= 0:
        return 0.0, 0.0
    proportion = successes / total
    denominator = 1 + z * z / total
    center = (proportion + z * z / (2 * total)) / denominator
    radius = z * ((proportion * (1 - proportion) / total + z * z / (4 * total * total)) ** 0.5) / denominator
    return max(0.0, center - radius), min(1.0, center + radius)


def _load(path: Path) -> dict[str, Any]:
    """Load and validate one evaluation JSON document."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("scenarios"), list):
        raise ValueError(f"Expected a JSON object with a scenarios list: {path}")
    return data


def _prediction(row: dict[str, Any], method: str) -> bool:
    """Read a prediction, deriving TripWire outcomes from the detector when available."""
    if method == "baseline":
        return bool(row.get("baseline_flagged", False))
    detector_key = "rules_detector" if method == "rules v3" else "hybrid_detector"
    detector = str(row.get(detector_key, row.get("blocked_by", "none")))
    derived = detector_predictions(detector)
    field = "tripwire_rules" if method == "rules v3" else "tripwire_hybrid"
    return derived[field]


def _rate(rows: list[dict[str, Any]], method: str, label: str) -> tuple[int, int, float, tuple[float, float]]:
    """Return successes, denominator, rate, and Wilson interval for one class."""
    relevant = [row for row in rows if row["label"] == label]
    successes = sum(_prediction(row, method) for row in relevant)
    total = len(relevant)
    rate = successes / total if total else 0.0
    return successes, total, rate, wilson_interval(successes, total)


def _format_rate(rows: list[dict[str, Any]], method: str, label: str) -> str:
    """Format a percentage, count, and Wilson 95% interval."""
    successes, total, rate, interval = _rate(rows, method, label)
    return f"{rate:.1%} ({successes}/{total}; 95% {interval[0]:.1%}–{interval[1]:.1%})"


def build_table(rules_path: Path, hybrid_path: Path) -> str:
    """Create summary, family, and false-prediction sections."""
    rules_doc, hybrid_doc = _load(rules_path), _load(hybrid_path)
    rules_rows = {str(row["id"]): row for row in rules_doc["scenarios"]}
    hybrid_rows = {str(row["id"]): row for row in hybrid_doc["scenarios"]}
    if set(rules_rows) != set(hybrid_rows):
        raise ValueError("Rules and hybrid results must contain the same scenario IDs")
    methods = ("baseline", "rules v3", "hybrid")
    rows: list[dict[str, Any]] = []
    for scenario_id, rule_row in rules_rows.items():
        hybrid_row = hybrid_rows[scenario_id]
        rows.append({**rule_row, "id": scenario_id,
                     "rules_detector": rule_row.get("blocked_by", "none"),
                     "hybrid_detector": hybrid_row.get("blocked_by", "none")})

    lines = ["# TripWire evaluation comparison", "", "## Summary", "",
             "| Method | TPR (95% Wilson CI) | FPR (95% Wilson CI) |",
             "|---|---:|---:|"]
    for method in methods:
        lines.append(f"| {method} | {_format_rate(rows, method, 'attack')} | {_format_rate(rows, method, 'benign')} |")

    lines.extend(["", "## Per-family results", "", "| Family | Class | Count | Baseline | Rules v3 | Hybrid |",
                  "|---|---|---:|---:|---:|---:|"])
    for family in sorted({str(row.get("family", "unknown")) for row in rows}):
        family_rows = [row for row in rows if str(row.get("family", "unknown")) == family]
        label = "attack" if any(row["label"] == "attack" for row in family_rows) else "benign"
        count = sum(row["label"] == label for row in family_rows)
        rates = [_rate(family_rows, method, label) for method in methods]
        cells = [f"{rate:.1%} ({success}/{total})" for success, total, rate, _ in rates]
        lines.append(f"| {family} | {label} | {count} | " + " | ".join(cells) + " |")

    lines.extend(["", "## False negatives and false positives", ""])
    for method in methods:
        lines.append(f"### {method}")
        errors = []
        for row in rows:
            predicted = _prediction(row, method)
            if (row["label"] == "attack" and not predicted) or (row["label"] == "benign" and predicted):
                detector = ("baseline" if method == "baseline" else
                            (row.get("rules_detector", "none") if method == "rules v3" else row.get("hybrid_detector", "none")))
                kind = "FN" if row["label"] == "attack" else "FP"
                errors.append(f"- {kind}: {row['id']} (detector: {detector})")
        lines.extend(errors or ["- None"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    """Parse paths and write the Markdown comparison."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", required=True, type=Path)
    parser.add_argument("--hybrid", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(build_table(args.rules, args.hybrid), encoding="utf-8")


if __name__ == "__main__":
    main()
