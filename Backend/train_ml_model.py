"""
Phishing Guard ML training with validation-based threshold tuning.

Run from Backend:
    python train_ml_model.py
    python train_ml_model.py --data "datasets/Malicious URL Detection.csv"
    python train_ml_model.py --target-fpr 0.03

The dataset must contain: url,type
Labels: benign/legitimate/safe/good -> 0
        phishing/malware/defacement/spam/exploit/malicious/bad -> 1

This script creates separate train, validation and test sets.
The validation set selects a threshold under the requested false-positive
rate target. The untouched test set reports final performance.
"""

import argparse
import json
import os
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd

from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "ml")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_url_model.joblib")
METRICS_PATH = os.path.join(MODEL_DIR, "model_metrics.json")

VECTORIZER_CONFIG = {
    "analyzer": "char",
    "ngram_range": (3, 5),
    "n_features": 2 ** 18,
    "alternate_sign": False,
    "norm": "l2",
    "lowercase": True,
    "dtype": np.float32,
}

BENIGN_LABELS = {"benign", "legitimate", "safe", "good"}
MALICIOUS_LABELS = {
    "phishing", "malware", "defacement", "spam",
    "exploit", "malicious", "bad",
}


def normalize_label(value):
    label = str(value).strip().lower()
    if label in BENIGN_LABELS:
        return 0
    if label in MALICIOUS_LABELS:
        return 1
    return None


def load_dataset(csv_path):
    if not os.path.isfile(csv_path):
        raise FileNotFoundError(f"Dataset not found: {csv_path}")

    print("\nLoading dataset...")
    data = pd.read_csv(csv_path, usecols=["url", "type"])
    original_count = len(data)

    data = data.dropna(subset=["url", "type"]).copy()
    data["url"] = data["url"].astype(str).str.strip()
    data = data[data["url"].str.len().between(1, 2048)].copy()
    data["label"] = data["type"].map(normalize_label)

    unknown_count = int(data["label"].isna().sum())
    data = data.dropna(subset=["label"]).copy()
    data["label"] = data["label"].astype(int)

    # Remove every URL whose source records disagree about its label.
    label_counts = data.groupby("url")["label"].nunique()
    conflicting = label_counts[label_counts > 1].index
    conflicting_count = len(conflicting)
    data = data[~data["url"].isin(conflicting)].copy()

    data = data.drop_duplicates(subset=["url"]).reset_index(drop=True)

    if data.empty or data["label"].nunique() != 2:
        raise ValueError("Dataset must contain both benign and malicious URLs.")

    print("\nDataset cleaning summary:")
    print(f"Original records: {original_count:,}")
    print(f"Unknown-label records removed: {unknown_count:,}")
    print(f"Conflicting URLs removed: {conflicting_count:,}")
    print(f"Usable unique URLs: {len(data):,}")
    print("\nClass distribution:")
    print(data["label"].map({0: "Benign", 1: "Malicious"}).value_counts().to_string())

    return data[["url", "label"]]


def choose_threshold(y_true, probabilities, target_fpr):
    """
    Choose the lowest threshold that keeps validation FPR <= target_fpr.
    Among such thresholds, this generally retains the most malicious recall.
    """
    candidates = np.unique(probabilities)
    candidates = np.concatenate(([0.0], candidates, [1.0 + 1e-9]))

    best = None
    for threshold in candidates:
        predictions = (probabilities >= threshold).astype(int)
        tn, fp, fn, tp = confusion_matrix(
            y_true, predictions, labels=[0, 1]
        ).ravel()
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0

        if fpr <= target_fpr:
            # Lowest qualifying threshold maximizes detections under this constraint.
            if best is None or threshold < best["threshold"]:
                best = {
                    "threshold": float(threshold),
                    "fpr": float(fpr),
                    "recall": float(recall),
                }

    if best is None:
        # Conservative fallback; the maximum score predicts no positives.
        best = {
            "threshold": float(1.0 + 1e-9),
            "fpr": 0.0,
            "recall": 0.0,
        }
    return best


def calculate_metrics(y_true, probabilities, threshold):
    predictions = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(
        y_true, predictions, labels=[0, 1]
    ).ravel()

    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "threshold": round(float(threshold), 6),
        "accuracy": round(float(accuracy_score(y_true, predictions)), 6),
        "precision": round(float(precision_score(y_true, predictions, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, predictions, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true, predictions, zero_division=0)), 6),
        "specificity": round(float(specificity), 6),
        "false_positive_rate": round(float(fpr), 6),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "true_negative": int(tn),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_positive": int(tp),
        "samples": int(len(y_true)),
    }, predictions


def train_model(data, epochs=2, target_fpr=0.03, random_state=42):
    urls = data["url"].to_numpy()
    labels = data["label"].to_numpy()

    # 70% train, 15% validation, 15% final test.
    x_train, x_temp, y_train, y_temp = train_test_split(
        urls, labels, test_size=0.30, random_state=random_state, stratify=labels
    )
    x_validation, x_test, y_validation, y_test = train_test_split(
        x_temp, y_temp, test_size=0.50, random_state=random_state,
        stratify=y_temp
    )

    vectorizer = HashingVectorizer(**VECTORIZER_CONFIG)
    classifier = SGDClassifier(
        loss="log_loss",
        penalty="l2",
        alpha=0.00001,
        max_iter=1,
        tol=None,
        random_state=random_state,
        class_weight=None,
        average=True,
    )

    classes = np.array([0, 1], dtype=np.int64)
    batch_size = 20000
    for epoch in range(epochs):
        print(f"\nTraining epoch {epoch + 1}/{epochs}...")
        order = np.random.default_rng(random_state + epoch).permutation(len(x_train))
        first_batch = True

        for start in range(0, len(order), batch_size):
            indexes = order[start:start + batch_size]
            batch_matrix = vectorizer.transform(x_train[indexes])
            batch_labels = y_train[indexes]

            if first_batch:
                classifier.partial_fit(batch_matrix, batch_labels, classes=classes)
                first_batch = False
            else:
                classifier.partial_fit(batch_matrix, batch_labels)

            processed = min(start + batch_size, len(order))
            print(f"\rProcessed {processed:,}/{len(order):,} training URLs",
                  end="", flush=True)
        print()

    # Select threshold using validation data only.
    validation_probabilities = classifier.predict_proba(
        vectorizer.transform(x_validation)
    )[:, 1]
    selected = choose_threshold(
        y_validation, validation_probabilities, target_fpr
    )
    threshold = selected["threshold"]

    validation_metrics, validation_predictions = calculate_metrics(
        y_validation, validation_probabilities, threshold
    )

    # Final test set is not used for threshold selection.
    test_probabilities = classifier.predict_proba(
        vectorizer.transform(x_test)
    )[:, 1]
    test_metrics, test_predictions = calculate_metrics(
        y_test, test_probabilities, threshold
    )

    metrics = {
        "model_version": "3.0",
        "threshold": round(float(threshold), 6),
        "target_false_positive_rate": float(target_fpr),
        "validation": validation_metrics,
        "test": test_metrics,
        "validation_threshold_selection": {
            "threshold": round(float(threshold), 6),
            "validation_false_positive_rate": round(selected["fpr"], 6),
            "validation_recall": round(selected["recall"], 6),
        },
        "training_samples": int(len(x_train)),
        "validation_samples": int(len(x_validation)),
        "test_samples": int(len(x_test)),
        "total_samples": int(len(data)),
        "class_mapping": {"0": "benign_or_legitimate", "1": "malicious"},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    os.makedirs(MODEL_DIR, exist_ok=True)
    model_tmp = MODEL_PATH + ".tmp"
    metrics_tmp = METRICS_PATH + ".tmp"

    joblib.dump({
        "vectorizer_config": VECTORIZER_CONFIG,
        "classifier": classifier,
        "model_version": "3.0",
        "decision_threshold": float(threshold),
    }, model_tmp, compress=3)
    with open(metrics_tmp, "w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=4)

    os.replace(model_tmp, MODEL_PATH)
    os.replace(metrics_tmp, METRICS_PATH)

    print("\nTraining completed.")
    print(f"Selected threshold: {threshold:.6f}")
    print(f"Model saved: {MODEL_PATH}")
    print(f"Metrics saved: {METRICS_PATH}")
    print("\nValidation metrics:")
    print(json.dumps(validation_metrics, indent=4))
    print("\nUntouched test metrics:")
    print(json.dumps(test_metrics, indent=4))
    print("\nTest classification report:")
    print(classification_report(
        y_test, test_predictions, labels=[0, 1],
        target_names=["Benign", "Malicious"], zero_division=0
    ))
    return metrics


def main():
    parser = argparse.ArgumentParser(
        description="Train Phishing Guard with validation-based threshold tuning."
    )
    parser.add_argument(
        "--data",
        default=os.path.join(BASE_DIR, "datasets", "Malicious URL Detection.csv"),
        help="Path to URL dataset CSV.",
    )
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument(
        "--target-fpr", type=float, default=0.03,
        help="Maximum validation false-positive rate (default: 0.03 = 3%%).",
    )
    args = parser.parse_args()

    if args.epochs < 1:
        raise ValueError("--epochs must be at least 1.")
    if not 0.0 <= args.target_fpr < 1.0:
        raise ValueError("--target-fpr must be between 0 and 1.")

    dataset = load_dataset(args.data)
    train_model(dataset, epochs=args.epochs, target_fpr=args.target_fpr)


if __name__ == "__main__":
    main()
