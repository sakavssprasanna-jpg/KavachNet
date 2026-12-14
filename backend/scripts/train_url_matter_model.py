"""Train and persist the Full Matter + Embedded URL Scam ML Classifier."""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from engines.url_matter_classifier import (  # noqa: E402
    METRICS_PATH,
    MODEL_PATH,
    train_and_save_url_matter_model,
)


def main() -> None:
    metrics = train_and_save_url_matter_model()
    print(
        f"Trained url_matter_model on {metrics['total_samples']} samples "
        f"(scam={metrics['scam_samples']}, safe={metrics['safe_samples']}, "
        f"user_trained={metrics['user_trained_samples']})"
    )
    print(
        f"CV Metrics -> Accuracy: {metrics['accuracy']:.4f} | "
        f"Precision: {metrics['precision']:.4f} | "
        f"Recall: {metrics['recall']:.4f} | F1: {metrics['f1']:.4f} | "
        f"FPR: {metrics.get('false_positive_rate', 0.0):.4f} | "
        f"Brier: {metrics.get('brier_score', 0.0):.4f}"
    )
    heldout = metrics.get("heldout_evaluation")
    if heldout:
        print(
            f"Held-Out ({heldout['total_samples']} samples, overlap={heldout['leakage_overlap_count']}) -> "
            f"Accuracy: {heldout['accuracy']:.4f} | Precision: {heldout['precision']:.4f} | "
            f"Recall: {heldout['recall']:.4f} | F1: {heldout['f1']:.4f} | "
            f"FPR: {heldout['false_positive_rate']:.4f} | Brier: {heldout['brier_score']:.4f}"
        )
    print(f"Saved model artifact: {MODEL_PATH}")
    print(f"Saved metrics JSON:   {METRICS_PATH}")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
