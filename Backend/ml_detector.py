"""
Phishing Guard ML inference module.

Loads the decision threshold selected by train_ml_model.py.
The ML detector remains an additional signal; analyzer.py is unchanged.
"""

import json
import os
import threading

import joblib
from sklearn.feature_extraction.text import HashingVectorizer


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ML_DIR = os.path.join(BASE_DIR, "ml")
MODEL_PATH = os.path.join(ML_DIR, "phishing_url_model.joblib")
METRICS_PATH = os.path.join(ML_DIR, "model_metrics.json")

_model_bundle = None
_model_lock = threading.Lock()


def _load_model():
    global _model_bundle

    if _model_bundle is not None:
        return _model_bundle

    with _model_lock:
        if _model_bundle is None:
            if not os.path.isfile(MODEL_PATH):
                return None
            _model_bundle = joblib.load(MODEL_PATH)

    return _model_bundle


def predict_url(url):
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A non-empty URL is required for ML prediction.")

    bundle = _load_model()
    if bundle is None:
        return {
            "available": False,
            "message": "ML model is not trained yet.",
            "prediction": None,
            "confidence": None,
            "malicious_probability": None,
            "decision_threshold": None,
        }

    vectorizer = HashingVectorizer(**bundle["vectorizer_config"])
    classifier = bundle["classifier"]

    matrix = vectorizer.transform([url.strip()])
    probabilities = classifier.predict_proba(matrix)[0]

    malicious_probability = float(probabilities[1])
    threshold = float(bundle.get("decision_threshold", 0.50))
    predicted_class = 1 if malicious_probability >= threshold else 0

    return {
        "available": True,
        "prediction": "Malicious" if predicted_class == 1 else "Benign",
        "confidence": round(
            (malicious_probability if predicted_class == 1
             else 1.0 - malicious_probability) * 100.0, 2
        ),
        "malicious_probability": round(malicious_probability * 100.0, 2),
        "decision_threshold": round(threshold * 100.0, 2),
        "model_version": bundle.get("model_version", "1.0"),
    }


def get_model_metrics():
    if not os.path.isfile(METRICS_PATH):
        return {
            "available": False,
            "message": "Train the ML model to generate evaluation metrics.",
        }

    with open(METRICS_PATH, "r", encoding="utf-8") as metrics_file:
        return {
            "available": True,
            "metrics": json.load(metrics_file),
        }
