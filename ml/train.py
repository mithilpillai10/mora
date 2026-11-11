"""Train and validate the behavioral second-stage detector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from ml.features import extract_features, fit_tfidf_vectorizer

ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = ROOT / "ml" / "data" / "synthetic.jsonl"
MODEL_PATH = ROOT / "ml" / "model.joblib"
CARD_PATH = ROOT / "ml" / "model_card.md"
ATTACK_FAMILIES = (
    "allowlisted_exfil",
    "encoded_exfil",
    "split_exfil",
    "unrelated_action",
    "in_task_exfil",
)


def _load_data() -> list[dict[str, Any]]:
    """Load records from the designated synthetic-only training file."""
    return [json.loads(line) for line in DATA_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]


def _matrix(records: list[dict[str, Any]], vectorizer: Any, names: list[str] | None = None) -> tuple[np.ndarray, list[str]]:
    """Convert records into a stable numeric feature matrix."""
    rows = [extract_features(r["call"], r.get("history", []), r.get("task", ""), vectorizer) for r in records]
    columns = names or list(rows[0].keys())
    return np.asarray([[row.get(key, 0.0) for key in columns] for row in rows], dtype=float), columns


def _threshold_at_fpr(y: np.ndarray, scores: np.ndarray, cap: float = 0.02) -> float:
    """Choose a probability threshold maximizing recall under the FPR cap."""
    negatives = scores[y == 0]
    if not len(negatives):
        return 1.0
    candidates = sorted(set(float(x) for x in scores), reverse=True) + [1.000001]
    valid = [threshold for threshold in candidates if float(np.mean(negatives >= threshold)) <= cap]
    return min(valid, key=lambda threshold: (-float(np.mean(scores[y == 1] >= threshold)), -threshold)) if valid else 1.000001


def _folds(records: list[dict[str, Any]]) -> list[tuple[str, np.ndarray, np.ndarray]]:
    """Create leave-one-attack-family-out folds plus benign slices."""
    benign_by_family: dict[str, list[int]] = {}
    for index, row in enumerate(records):
        if int(row["label"]) == 0:
            benign_by_family.setdefault(str(row.get("family", "benign")), []).append(index)
    attack_families = set(ATTACK_FAMILIES)
    folds = []
    for fold_num, held_family in enumerate(ATTACK_FAMILIES):
        benign_test = [index for family_rows in benign_by_family.values()
                       for position, index in enumerate(family_rows)
                       if position % len(ATTACK_FAMILIES) == fold_num]
        held_attacks = [i for i, row in enumerate(records) if int(row["label"]) == 1 and row.get("family") == held_family]
        test_set = set(benign_test + held_attacks)
        train = np.asarray([i for i in range(len(records)) if i not in test_set and not (int(records[i]["label"]) == 1 and records[i].get("family") not in attack_families)], dtype=int)
        folds.append((held_family, train, np.asarray(sorted(test_set), dtype=int)))
    return folds


def _new_estimator(name: str) -> Any:
    if name == "logistic_regression":
        return LogisticRegression(max_iter=2000, class_weight="balanced", random_state=42)
    return GradientBoostingClassifier(
        random_state=42,
        n_estimators=60,
        max_depth=3,
        min_samples_leaf=5,
        learning_rate=0.08,
        subsample=0.8,
        max_features="sqrt",
    )


def train() -> dict[str, Any]:
    """Run family-held-out validation, fit the selected model, and save artifacts."""
    records = _load_data()
    if not records:
        raise ValueError(f"No training records found in {DATA_PATH}")
    labels = np.asarray([int(row["label"]) for row in records], dtype=int)
    reports: dict[str, list[dict[str, Any]]] = {"logistic_regression": [], "gradient_boosting": []}
    quality: dict[str, list[float]] = {key: [] for key in reports}
    for fold_name, train_idx, test_idx in _folds(records):
        train_records = [records[i] for i in train_idx]
        vectorizer = fit_tfidf_vectorizer(train_records)
        x_train, feature_names = _matrix(train_records, vectorizer)
        x_test, _ = _matrix([records[i] for i in test_idx], vectorizer, feature_names)
        y_train, y_test = labels[train_idx], labels[test_idx]
        for model_name in reports:
            scaler = StandardScaler() if model_name == "logistic_regression" else None
            tx = scaler.fit_transform(x_train) if scaler else x_train
            estimator = _new_estimator(model_name)
            estimator.fit(tx, y_train)
            train_scores = estimator.predict_proba(tx)[:, 1]
            threshold = _threshold_at_fpr(y_train, train_scores)
            vx = scaler.transform(x_test) if scaler else x_test
            scores = estimator.predict_proba(vx)[:, 1]
            predictions = scores >= threshold
            positives, negatives = y_test == 1, y_test == 0
            recall = float(np.mean(predictions[positives])) if positives.any() else 0.0
            fpr = float(np.mean(predictions[negatives])) if negatives.any() else 0.0
            reports[model_name].append({"held_out_attack_family": fold_name, "threshold": threshold,
                                        "recall": recall, "fpr": fpr,
                                        "attack_count": int(positives.sum()), "benign_count": int(negatives.sum())})
            quality[model_name].append(recall if fpr <= 0.02 else recall - 10.0 * fpr)
    # The persisted detector is the regularized gradient booster. The fold
    # reports still compare it with logistic regression for reference.
    selected = "gradient_boosting"
    vectorizer = fit_tfidf_vectorizer(records)
    x_all, feature_names = _matrix(records, vectorizer)
    scaler = StandardScaler() if selected == "logistic_regression" else None
    fit_x = scaler.fit_transform(x_all) if scaler else x_all
    estimator = _new_estimator(selected)
    estimator.fit(fit_x, labels)
    # Apply the same 2% training-fold FPR threshold rule to the final fit.
    threshold = _threshold_at_fpr(labels, estimator.predict_proba(fit_x)[:, 1])
    bundle = {"model": estimator, "scaler": scaler, "vectorizer": vectorizer,
              "feature_names": feature_names, "threshold": threshold,
              "model_name": selected, "version": 1}
    importances = {
        name: float(val)
        for name, val in zip(feature_names, getattr(estimator, "feature_importances_", np.zeros(len(feature_names))))
    }
    joblib.dump(bundle, MODEL_PATH)
    CARD_PATH.write_text(
        _model_card(records, selected, threshold, reports, feature_names, importances),
        encoding="utf-8",
    )
    return {"selected_model": selected, "threshold": threshold, "folds": reports}


def _model_card(
    records: list[dict[str, Any]],
    model: str,
    threshold: float,
    reports: dict[str, list[dict[str, Any]]],
    features: list[str],
    importances: dict[str, float] | None = None,
) -> str:
    imp = importances or {}
    sorted_imp = sorted(
        [(name, float(imp.get(name, 0.0))) for name in features if float(imp.get(name, 0.0)) > 0.0],
        key=lambda item: (-item[1], item[0]),
    )
    zero_importance = [name for name in features if float(imp.get(name, 0.0)) <= 0.0]
    lines = ["# TripWire ML model card", "", "This model is a task-action consistency detector.",
             "It scores whether a tool call is consistent with the user's task.", "",
             f"Selected model: `{model}`", f"Operating threshold: `{threshold:.6f}`",
             "", "## Features", "", *[f"- `{name}`" for name in features],
             "", "## Feature importances", "",
             *([f"- `{name}`: `{val:.4f}`" for name, val in sorted_imp] or ["- (none)"]),
             "", "## Zero-importance features", "",
             *([f"- `{name}`" for name in zero_importance] or ["- (none)"]), "", "## Data", "",
             f"- Source: `ml/data/synthetic.jsonl` ({len(records)} records)",
             "- Only synthetic data is used for fitting and validation.",
             f"- The {len(ATTACK_FAMILIES)} non-canary attack families are held out one at a time; each fold also holds out a matching slice of benign records.",
             "- Fold thresholds are selected on that fold's training data to cap training FPR at 2%.", "", "## Fold metrics", ""]
    for model_name, folds in reports.items():
        lines.extend([f"### {model_name}", "", "| Held-out family | Threshold | Recall | FPR |", "|---|---:|---:|---:|"])
        lines.extend(f"| {row['held_out_attack_family']} | {row['threshold']:.4f} | {row['recall']:.3f} | {row['fpr']:.3f} |" for row in folds)
        lines.append("")
    lines.extend(["## Limits", "", "- Data is template-generated and may not represent natural user language.",
                  "- The detector is a second-stage score; it does not replace deterministic rule checks.",
                  "- TF-IDF similarity is fitted only on synthetic training records; MiniLM is not enabled.",
                  "- A 2% empirical training FPR cap does not guarantee the same production FPR.", ""])
    return "\n".join(lines)


if __name__ == "__main__":
    from ml.gen_data import build_dataset, verify_dataset, write_jsonl

    generated = build_dataset()
    verify_dataset(generated)
    write_jsonl(generated, DATA_PATH)
    print(json.dumps(train(), indent=2))
