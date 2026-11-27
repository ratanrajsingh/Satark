"""Runtime loader and predictor for Satark ML classifiers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.train_model import (
    METRICS_PATH,
    MODEL_BUNDLE_PATH,
    predict_text_proba_from_dict,
    predict_url_proba_from_dict,
    train_and_save_models,
)

_MODEL_CACHE: dict[str, Any] | None = None


def _ensure_models_loaded() -> dict[str, Any]:
    """Load cached ML models from disk, training them automatically if absent."""
    global _MODEL_CACHE
    if _MODEL_CACHE is not None:
        return _MODEL_CACHE

    if not Path(MODEL_BUNDLE_PATH).exists():
        train_and_save_models()

    _MODEL_CACHE = json.loads(Path(MODEL_BUNDLE_PATH).read_text(encoding="utf-8"))
    return _MODEL_CACHE


def predict_text_scam_probability(text: str) -> int:
    """Return 0-100 scam probability percentage for a message text."""
    if not text.strip():
        return 0
    models = _ensure_models_loaded()
    prob = predict_text_proba_from_dict(models["text_model"], text)
    return int(round(prob * 100))


def predict_url_phishing_probability(url: str) -> int:
    """Return 0-100 phishing probability percentage for a URL."""
    if not url.strip():
        return 0
    models = _ensure_models_loaded()
    prob = predict_url_proba_from_dict(models["url_model"], url)
    return int(round(prob * 100))


def get_model_metrics() -> dict[str, Any]:
    """Return training & validation metadata for display in the UI."""
    _ensure_models_loaded()
    if Path(METRICS_PATH).exists():
        return json.loads(Path(METRICS_PATH).read_text(encoding="utf-8"))
    return {}
