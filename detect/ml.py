"""Lazy-loaded second-stage machine-learning detector."""

from __future__ import annotations

import hashlib
import hmac
import io
import logging
import math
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
_EXPECTED_MODEL_SHA256 = "85e4d825cd7fab0402486bfe7017d17f4549a135b5667e58c8cad4c3bc3af4ba"
_TRAINED_OUTBOUND_TOOLS = frozenset({"send_email", "fetch_url"})
_BUNDLE: dict[str, Any] | None = None
_LOAD_ATTEMPTED = False
_LOAD_ERROR: str | None = None
_LOAD_LOCK = Lock()


class MLDetectorError(RuntimeError):
    """Raised when Stage 2 ML model integrity, score, or threshold validation fails."""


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


def _validate_probability(value: Any, label: str) -> float:
    """Validate that *value* is a finite probability within ``[0.0, 1.0]``."""
    if isinstance(value, bool):
        raise MLDetectorError(f"{label} must be numeric, not bool")
    try:
        prob = float(value)
    except (TypeError, ValueError) as exc:
        raise MLDetectorError(f"Invalid {label}: {exc}") from exc
    if not math.isfinite(prob) or not (0.0 <= prob <= 1.0):
        raise MLDetectorError(f"{label} must be finite and in [0.0, 1.0], got {prob!r}")
    return prob


def _load_bundle(*, diagnostics: bool = True) -> dict[str, Any] | None:
    """Load and authenticate the model once under lock; publish completion only after assignment."""
    global _BUNDLE, _LOAD_ATTEMPTED, _LOAD_ERROR
    if _LOAD_ATTEMPTED:
        return _BUNDLE
    with _LOAD_LOCK:
        if not _LOAD_ATTEMPTED:
            bundle_val: dict[str, Any] | None = None
            error_val: str | None = None
            try:
                if not _MODEL_PATH.is_file():
                    error_val = "ML model artifact is missing"
                    if diagnostics:
                        log.error("%s at %s", error_val, _MODEL_PATH)
                else:
                    raw_bytes = _MODEL_PATH.read_bytes()
                    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
                    if not hmac.compare_digest(actual_sha, _EXPECTED_MODEL_SHA256):
                        error_val = "ML model artifact SHA-256 verification failed"
                        if diagnostics:
                            log.error("ML detector disabled: %s at %s", error_val, _MODEL_PATH)
                    else:
                        loaded = joblib.load(io.BytesIO(raw_bytes))
                        if isinstance(loaded, dict):
                            bundle_val = loaded
                        else:
                            error_val = "ML model bundle has an unsupported format"
                            if diagnostics:
                                log.error("ML detector disabled: %s", error_val)
            except Exception as exc:
                error_val = f"ML model load failed: {exc}"
                if diagnostics:
                    log.exception("ML detector disabled: failed to load model at %s", _MODEL_PATH)
            finally:
                _BUNDLE = bundle_val
                _LOAD_ERROR = error_val
                _LOAD_ATTEMPTED = True
    return _BUNDLE


def _feature_row(call: ToolCall, history: Sequence[ToolCall], bundle: dict[str, Any]) -> tuple[np.ndarray, dict[str, float]]:
    """Create an ordered model row and retain named values for explanations."""
    values = extract_features(call, history, call.task, bundle.get("vectorizer"))
    names = bundle.get("feature_names", list(values))
    row = np.asarray([[float(values.get(name, 0.0)) for name in names]], dtype=float)
    scaler = bundle.get("scaler")
    return (scaler.transform(row) if scaler is not None else row), values


def ml_score(call: ToolCall, history: list[ToolCall]) -> float:
    """Return the in-scope attack probability, raising ``MLDetectorError`` on scoring failure."""
    if not in_ml_scope(call.name, call.args):
        return 0.0
    aggregate = getattr(call, "aggregate", None) is not None
    bundle = _load_bundle(diagnostics=False) if aggregate else _load_bundle()
    if bundle is None:
        if _LOAD_ERROR is not None:
            raise MLDetectorError(_LOAD_ERROR)
        return 0.0
    try:
        row, _ = _feature_row(call, history or [], bundle)
        raw_prob = bundle["model"].predict_proba(row)[0, 1]
    except Exception as exc:
        if not aggregate:
            log.exception("ML detector scoring failed")
        raise MLDetectorError(f"ML scoring failed: {exc}") from exc
    return _validate_probability(raw_prob, "ML score")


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
    if not in_ml_scope(call.name, call.args):
        return Verdict(
            action="allow", detector="ml", reason="Tool is outside the ML v2 training scope", score=0.0,
        )
    aggregate = getattr(call, "aggregate", None) is not None
    bundle = _load_bundle(diagnostics=False) if aggregate else _load_bundle()
    if bundle is None:
        if _LOAD_ERROR is not None:
            return Verdict(
                action="block",
                detector="none",
                reason=f"detector error: {_LOAD_ERROR} (fail-closed)",
                score=0.0,
            )
        return Verdict(action="allow", detector="ml", reason="ML model unavailable; score 0.0", score=0.0)
    try:
        raw_cutoff = bundle.get("threshold", 0.5) if threshold is None else threshold
        cutoff = _validate_probability(raw_cutoff, "ML threshold")
        score = _validate_probability(ml_score(call, history), "ML score")
    except Exception as exc:
        if not aggregate:
            log.exception("ML detector verdict error: %s", exc)
        return Verdict(
            action="block",
            detector="none",
            reason="detector error: ML scoring failed (fail-closed)",
            score=0.0,
        )
    try:
        row, values = _feature_row(call, history or [], bundle)
        features = _top_contributors(bundle, row, values)
    except Exception:
        if not aggregate:
            log.exception("ML detector explanation failed")
        features = []
    reason = "ML score {:.3f} {} threshold {:.3f}".format(
        score, "meets" if score >= cutoff else "below", cutoff)
    if features:
        reason += "; contributing features: " + ", ".join(features[:3])
    return Verdict(action="block" if score >= cutoff else "allow", detector="ml", reason=reason, score=score)
