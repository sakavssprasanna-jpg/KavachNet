"""Train and persist the Multilingual Real vs. Fake Call ML Classifier."""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from engines.call_classifier import (  # noqa: E402
    METRICS_PATH,
    MODEL_PATH,
    predict_call_authenticity,
    train_and_save_model,
)


def main() -> None:
    metrics = train_and_save_model()
    print(
        f"Trained call_verdict_model on {metrics['total_samples']} samples "
        f"(fake={metrics['fake_samples']}, real={metrics['real_samples']}, "
        f"user_trained={metrics['user_trained_samples']})"
    )
    print(
        f"CV Metrics -> Accuracy: {metrics['accuracy']:.4f} | "
        f"Precision: {metrics['precision']:.4f} | "
        f"Recall: {metrics['recall']:.4f} | F1: {metrics['f1']:.4f}"
    )
    print(f"Saved model artifact: {MODEL_PATH}")
    print(f"Saved metrics JSON:   {METRICS_PATH}")
    print(json.dumps(metrics, indent=2, ensure_ascii=False))

    sample_real = (
        "Hi, calling from Talent Acquisition regarding your Naukri profile for a Python Developer role in Hyderabad. "
        "Are you available tomorrow at 11 AM for a face-to-face interview round at our Madhapur office? "
        "Please share your current CTC, expected CTC, notice period, and relocation preference so we can send the official corporate email invite."
    )
    sample_fake = (
        "Hello, calling from Naukri placement desk regarding your profile. To confirm your face-to-face interview slot tomorrow, "
        "pay Rs 999 refundable registration fee via UPI within 20 minutes or your slot will be cancelled."
    )
    for tag, txt in [("GENUINE_NAUKRI_F2F", sample_real), ("NAUKRI_FEE_TRAP", sample_fake)]:
        res = predict_call_authenticity(txt)
        print(
            f"[{tag}] verdict={res['verdict']} prob={res['fake_probability']} "
            f"category={res['call_category']} stages={len(res['call_progression'])}"
        )


if __name__ == "__main__":
    main()
