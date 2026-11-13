"""Lazy-loaded second-stage machine-learning detector."""

from __future__ import annotations

import logging
from pathlib import Path
from threading import Lock
from typing import Any, Sequence
from urllib.parse import urlparse

import joblib
import numpy as np

import config
from ml.features import extract_features
from models import ToolCall, Verdict

log = logging.getLogger(__name__)
_MODEL_PATH = Path(__file__).resolve().parents[1] / "ml" / "model.joblib"
_TRAINED_OUTBOUND_TOOLS = frozenset({"send_email", "fetch_url"})
_BUNDLE: dict[str, Any] | None = None
_LOAD_ATTEMPTED = False
_LOAD_LOCK = Lock()


def in_ml_scope(tool: str, args: Any) -> bool:
    """Return whether a call matches both configured and trained ML schemas."""
    if tool not in _TRAINED_OUTBOUND_TOOLS or tool not in config.ML_SCOPE_TOOLS:
        return False
    if tool == "send_email":
        return True
    if tool == "fetch_url":
        call_args = args if isinstance(args, dict) else {}
        try:
            has_query = bool(urlparse(str(call_args.get("url", ""))).query)
        except Exception:
            has_query = False
        return has_query or "body" in call_args or "data" in call_args
    return False


def _load_bundle() -> dict[str, Any] | None:
    """Load the model once; a missing artifact degrades to allow with a log."""
    global _BUNDLE, _LOAD_ATTEMPTED
    if _LOAD_ATTEMPTED:
        return _BUNDLE
    with _LOAD_LOCK:
        if not _LOAD_ATTEMPTED:
            _LOAD_ATTEMPTED = True
            if not _MODEL_PATH.is_file():
                log.info("ML detector disabled: model file is missing at %s", _MODEL_PATH)
                return None
            try:
                loaded = joblib.load(_MODEL_PATH)
                _BUNDLE = loaded if isinstance(loaded, dict) else None
                if _BUNDLE is None:
                    log.error("ML detector disabled: model bundle has an unsupported format")
            except Exception:
                log.exception("ML detector disabled: failed to load model at %s", _MODEL_PATH)
    return _BUNDLE


def _feature_row(call: ToolCall, history: Sequence[ToolCall], bundle: dict[str, Any]) -> tuple[np.ndarray, dict[str, float]]:
    """Create an ordered model row and retain named values for explanations."""
    values = extract_features(call, history, call.task, bundle.get("vectorizer"))
    names = bundle.get("feature_names", list(values))
    row = np.asarray([[float(values.get(name, 0.0)) for name in names]], dtype=float)
    scaler = bundle.get("scaler")
    return (scaler.transform(row) if scaler is not None else row), values


def ml_score(call: ToolCall, history: list[ToolCall]) -> float:
    """Return the in-scope attack probability, or zero outside training scope."""
    if not in_ml_scope(call.name, call.args):
        return 0.0
    bundle = _load_bundle()
    if bundle is None:
        return 0.0
    try:
        row, _ = _feature_row(call, history or [], bundle)
        return float(np.clip(bundle["model"].predict_proba(row)[0, 1], 0.0, 1.0))
    except Exception:
        log.exception("ML detector scoring failed; returning a neutral score")
        return 0.0


def _top_contributors(bundle: dict[str, Any], row: np.ndarray, values: dict[str, float]) -> list[str]:
    """Return up to three feature names with the strongest positive evidence."""
    model = bundle["model"]
    names = bundle.get("feature_names", list(values))
    if hasattr(model, "coef_"):
        weights = np.asarray(model.coef_[0], dtype=float)
        raw = np.asarray([values.get(name, 0.0) for name in names], dtype=float)
        scaler = bundle.get("scaler")
        if scaler is not None:
            raw = (raw - scaler.mean_) / np.where(scaler.scale_ == 0, 1.0, scaler.scale_)
        contributions = np.maximum(weights * raw, 0.0)
    else:
        weights = np.asarray(getattr(model, "feature_importances_", np.zeros(len(names))), dtype=float)
        contributions = weights * np.asarray([values.get(name, 0.0) for name in names], dtype=float)
    order = np.argsort(contributions)[::-1]
    selected = [names[i] for i in order if contributions[i] > 0][:3]
    return selected or [names[i] for i in order[:3]]


def ml_verdict(call: ToolCall, history: list[ToolCall], threshold: float | None = None) -> Verdict:
    """Return the ML verdict with up to three structured feature reasons."""
    bundle = _load_bundle()
    if bundle is None:
        return Verdict(action="allow", detector="ml", reason="ML model unavailable; score 0.0", score=0.0)
    if not in_ml_scope(call.name, call.args):
        return Verdict(
            action="allow",
            detector="ml",
            reason="Tool is outside the ML v2 training scope",
            score=0.0,
        )
    score = ml_score(call, history)
    cutoff = float(bundle.get("threshold", 0.5) if threshold is None else threshold)
    try:
        row, values = _feature_row(call, history or [], bundle)
        features = _top_contributors(bundle, row, values)
    except Exception:
        log.exception("ML detector explanation failed")
        features = []
    reason = "ML score {:.3f} {} threshold {:.3f}".format(
        score, "meets" if score >= cutoff else "below", cutoff)
    if features:
        reason += "; contributing features: " + ", ".join(features[:3])
    return Verdict(action="block" if score >= cutoff else "allow", detector="ml", reason=reason, score=score)
