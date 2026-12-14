"""Comprehensive regression tests for KavachNet Feature #3 (Visual & QR Shield)."""

from __future__ import annotations

import concurrent.futures
import io
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

os.environ.setdefault("KAVACHNET_DISABLE_WHOIS", "1")
os.environ.setdefault("KAVACHNET_DISABLE_WHISPER", "1")
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from engines.vision_qr_engine import VisualQrEngine


def _make_qr_array(text: str, box_size: int = 240, border: int = 30) -> np.ndarray:
    encoder = cv2.QRCodeEncoder_create()
    mat = encoder.encode(text)
    module_scale = max(6, box_size // max(1, mat.shape[0]))
    target_dim = mat.shape[0] * module_scale
    scaled = cv2.resize(mat, (target_dim, target_dim), interpolation=cv2.INTER_NEAREST)
    return cv2.copyMakeBorder(
        scaled, border, border, border, border, cv2.BORDER_CONSTANT, value=255
    )


def _encode_png(gray_or_bgr: np.ndarray) -> bytes:
    ok, buf = cv2.imencode(".png", gray_or_bgr)
    if not ok:
        raise RuntimeError("Failed to encode test PNG.")
    return buf.tobytes()


def _make_qr_with_banner_png(qr_text: str, banner_lines: list[str]) -> bytes:
    qr = _make_qr_array(qr_text, box_size=240, border=28)
    qr_bgr = cv2.cvtColor(qr, cv2.COLOR_GRAY2BGR)
    h_q, w_q = qr_bgr.shape[:2]
    banner_w = max(w_q, 1180)
    banner_h = max(145, 48 * len(banner_lines) + 44)
    canvas = np.full((h_q + banner_h, banner_w, 3), 255, dtype=np.uint8)
    x_off = (banner_w - w_q) // 2
    canvas[10 : 10 + h_q, x_off : x_off + w_q] = qr_bgr

    pil_img = Image.fromarray(cv2.cvtColor(canvas, cv2.COLOR_BGR2RGB))
    draw = ImageDraw.Draw(pil_img)
    font = None
    for candidate in ("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/cour.ttf", "C:/Windows/Fonts/arial.ttf"):
        if Path(candidate).exists():
            font = ImageFont.truetype(candidate, 24)
            break
    if font is None:
        font = ImageFont.load_default()

    y = h_q + 28
    for line in banner_lines:
        draw.text((28, y), line, fill=(15, 15, 15), font=font)
        y += 42
    out = io.BytesIO()
    pil_img.save(out, format="PNG")
    return out.getvalue()


class VisualQrShieldRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = VisualQrEngine(ocr_timeout_sec=12.0)

    def test_a_direct_google_https_qr_is_safe_and_deterministic(self) -> None:
        img = _encode_png(_make_qr_array("https://www.google.com"))
        res1 = self.engine.analyze(image_bytes=img, file_name="google.png")
        res2 = self.engine.analyze(image_bytes=img, file_name="google.png")

        self.assertEqual(res1["verdict"], "SAFE")
        self.assertEqual(res1["ml_verdict"], "SAFE")
        self.assertLess(res1["risk_score"], 20.0)
        self.assertGreaterEqual(res1["confidence"], 0.85)
        self.assertEqual(res1["ocr_status"], "SUCCESS")
        self.assertEqual(res1["ocr_evidence"]["safety_disclaimers"], [])

        qr_ev = res1["qr_evidence"]
        self.assertEqual(qr_ev["qr_detection_status"], "DETECTED")
        self.assertEqual(qr_ev["qr_count"], 1)
        item = qr_ev["items"][0]
        self.assertEqual(item["payload"], "https://www.google.com")
        self.assertEqual(item["payload_type"], "url")
        self.assertEqual(item["registered_domain"], "google.com")
        self.assertEqual(item["https_status"], "HTTPS")
        self.assertFalse(item["redirect_followed"])
        self.assertEqual(item["domain_reputation"], "VERIFIED_OFFICIAL")
        self.assertEqual(item["risk_indicators"], [])

        self.assertEqual(len(res1["url_evidence"]), 1)
        self.assertTrue(res1["url_evidence"][0]["ownership_reputation_verified"])
        self.assertEqual(len(res1["image_forensics"]["sha256_hash"]), 64)
        self.assertEqual(res1["verdict"], res2["verdict"])
        self.assertEqual(res1["risk_score"], res2["risk_score"])
        self.assertEqual(res1["reasons"], res2["reasons"])

    def test_b_unknown_domain_qr_never_treated_as_safe(self) -> None:
        img = _encode_png(_make_qr_array("https://unknown-portal-check.example/info"))
        res = self.engine.analyze(image_bytes=img, file_name="unknown.png")

        self.assertEqual(res["verdict"], "NEEDS_CONTEXT")
        self.assertNotEqual(res["verdict"], "SAFE")
        self.assertEqual(res["url_evidence"][0]["url_classification"], "UNKNOWN")
        self.assertFalse(res["url_evidence"][0]["ownership_reputation_verified"])
        self.assertFalse(res["url_evidence"][0]["redirect_followed"])
        self.assertTrue(
            any(
                "unknown" in m.lower() or "unverified" in m.lower()
                for m in res["verdict_explanation"]["missing_information"]
            )
        )

    def test_c_brand_impersonation_url_qr_detected_with_rag_contradiction(self) -> None:
        img = _encode_png(_make_qr_array("https://google.com.fake-site.xyz/verify"))
        res = self.engine.analyze(image_bytes=img, file_name="spoof.png")

        self.assertEqual(res["verdict"], "CRITICAL SCAM")
        self.assertEqual(res["ml_verdict"], "SCAM_TRAP")
        self.assertGreaterEqual(res["risk_score"], 70.0)
        flags = " ".join(res["qr_evidence"]["items"][0]["risk_indicators"])
        self.assertIn("BRAND_IMPERSONATION", flags)
        self.assertIn("SUSPICIOUS_TLD", flags)
        self.assertTrue(res["url_evidence"][0]["brand_impersonation_indicators"])
        self.assertFalse(res["url_evidence"][0]["redirect_followed"])
        self.assertEqual(res["company_check"]["link_alignment"], "MISMATCH")
        self.assertEqual(res["company_check"]["claim_support_status"], "CONTRADICTS")
        self.assertEqual(res["company_check"]["source_freshness"], "2026-12-13")

    def test_d_plain_text_qr_returns_needs_context_with_transparent_audit(self) -> None:
        img = _encode_png(_make_qr_array("Event Pass: Hall B Seat 42"))
        res = self.engine.analyze(image_bytes=img, file_name="plain.png")

        self.assertEqual(res["verdict"], "NEEDS_CONTEXT")
        self.assertEqual(res["qr_evidence"]["qr_detection_status"], "DETECTED")
        item = res["qr_evidence"]["items"][0]
        self.assertEqual(item["payload"], "Event Pass: Hall B Seat 42")
        self.assertEqual(item["payload_type"], "text")
        self.assertEqual(item["https_status"], "NOT_APPLICABLE")
        self.assertEqual(item["risk_indicators"], [])
        self.assertEqual(res["url_evidence"], [])
        self.assertTrue(res["verdict_explanation"]["missing_information"])

    def test_e_multiple_qr_codes_in_one_image_uses_strictest_risk(self) -> None:
        q1 = _make_qr_array("https://www.google.com", box_size=220, border=25)
        q2 = _make_qr_array("https://sbi-kyc-verify.xyz/login", box_size=220, border=25)
        q3 = _make_qr_array("https://unknown-vendor.example/menu", box_size=220, border=25)
        max_h = max(q1.shape[0], q2.shape[0], q3.shape[0])

        def _pad_h(arr: np.ndarray) -> np.ndarray:
            if arr.shape[0] >= max_h:
                return arr
            return cv2.copyMakeBorder(
                arr, 0, max_h - arr.shape[0], 0, 0, cv2.BORDER_CONSTANT, value=255
            )

        q1p, q2p, q3p = _pad_h(q1), _pad_h(q2), _pad_h(q3)
        spacer = np.full((max_h, 45), 255, dtype=np.uint8)
        multi_scam = _encode_png(np.hstack([q1p, spacer, q2p]))
        res_scam = self.engine.analyze(image_bytes=multi_scam, file_name="multi_scam.png")

        self.assertEqual(res_scam["qr_evidence"]["qr_count"], 2)
        self.assertEqual(len(res_scam["url_evidence"]), 2)
        self.assertEqual(res_scam["verdict"], "CRITICAL SCAM")

        multi_unk = _encode_png(np.hstack([q1p, spacer, q3p]))
        res_unk = self.engine.analyze(image_bytes=multi_unk, file_name="multi_unk.png")
        self.assertEqual(res_unk["qr_evidence"]["qr_count"], 2)
        self.assertEqual(res_unk["verdict"], "NEEDS_CONTEXT")

    def test_f_qr_image_with_safety_disclaimer_not_flagged_as_scam(self) -> None:
        safe_banner_img = _make_qr_with_banner_png(
            "https://www.google.com",
            ["Security Reminder: Never share your OTP or UPI PIN with anyone."],
        )
        res_safe = self.engine.analyze(image_bytes=safe_banner_img, file_name="disclaimer_safe.png")
        self.assertEqual(res_safe["ocr_status"], "SUCCESS")
        self.assertEqual(res_safe["verdict"], "SAFE")
        self.assertLess(res_safe["risk_score"], 20.0)
        self.assertTrue(res_safe["ocr_evidence"]["safety_disclaimers"])
        self.assertEqual(res_safe["ocr_evidence"]["suspicious_phrases"], [])

        unk_banner_img = _make_qr_with_banner_png(
            "https://unknown-portal-check.example/info",
            ["Do not disclose your OTP or banking password to callers."],
        )
        res_unk = self.engine.analyze(image_bytes=unk_banner_img, file_name="disclaimer_unk.png")
        self.assertEqual(res_unk["verdict"], "NEEDS_CONTEXT")
        self.assertTrue(res_unk["ocr_evidence"]["safety_disclaimers"])
        self.assertEqual(res_unk["ocr_evidence"]["suspicious_phrases"], [])

    def test_g_ocr_timeout_with_valid_qr_reports_incomplete_ocr_honestly(self) -> None:
        google_img = _encode_png(_make_qr_array("https://www.google.com"))
        scam_img = _encode_png(_make_qr_array("https://google.com.fake-site.xyz/verify"))

        class _TimeoutFuture:
            def result(self, timeout=None):  # noqa: ANN001, ARG002
                raise concurrent.futures.TimeoutError()

        with patch.object(self.engine._executor, "submit", return_value=_TimeoutFuture()):
            res_g = self.engine.analyze(image_bytes=google_img, file_name="timeout_google.png")
            res_s = self.engine.analyze(image_bytes=scam_img, file_name="timeout_scam.png")

        self.assertEqual(res_g["ocr_status"], "TIMEOUT")
        self.assertEqual(res_g["extracted_text"], "")
        self.assertFalse(res_g["ocr_evidence"]["text_analysis_complete"])
        self.assertEqual(res_g["qr_evidence"]["qr_detection_status"], "DETECTED")
        self.assertEqual(res_g["verdict"], "NEEDS_CONTEXT")
        self.assertTrue(
            any("timed out" in m.lower() for m in res_g["verdict_explanation"]["missing_information"])
        )

        self.assertEqual(res_s["ocr_status"], "TIMEOUT")
        self.assertEqual(res_s["verdict"], "CRITICAL SCAM")
        self.assertTrue(
            any("timed out" in m.lower() for m in res_s["verdict_explanation"]["missing_information"])
        )

    def test_h_undecodable_qr_invalid_image_and_unestablished_rag_claim(self) -> None:
        damaged = _make_qr_array("https://www.google.com", box_size=240, border=30)
        damaged[80:200, 80:200] = 128
        res_undecodable = self.engine.analyze(
            image_bytes=_encode_png(damaged), file_name="damaged.png"
        )
        self.assertEqual(res_undecodable["verdict"], "NEEDS_CONTEXT")
        self.assertEqual(res_undecodable["qr_evidence"]["qr_detection_status"], "UNKNOWN")
        self.assertGreaterEqual(res_undecodable["qr_evidence"]["undecodable_count"], 1)

        res_corrupt = self.engine.analyze(
            image_bytes=b"not-a-valid-png", file_name="corrupt.png"
        )
        self.assertEqual(res_corrupt["verdict"], "NEEDS_CONTEXT")
        self.assertEqual(res_corrupt["ocr_status"], "FAILED")
        self.assertEqual(
            res_corrupt["image_forensics"]["image_integrity_status"],
            "CORRUPT_OR_UNSUPPORTED",
        )

        unverified_poster = _make_qr_with_banner_png(
            "Hall 4 Desk 9",
            ["Apex Horizon Institute Official Scholarship Drive 2026"],
        )
        res_unverified = self.engine.analyze(
            image_bytes=unverified_poster, file_name="unverified_claim.png"
        )
        self.assertEqual(res_unverified["verdict"], "NEEDS_CONTEXT")
        self.assertEqual(
            res_unverified["company_check"]["claim_support_status"],
            "DOES_NOT_ESTABLISH",
        )

    def test_i_safe_signature_match_with_verified_official_source(self) -> None:
        img = _make_qr_with_banner_png(
            "https://careers.microsoft.com/us/en",
            ["Microsoft University Recruiting Official Application Portal"],
        )
        fake_user_match = {
            "matched": True,
            "label": 0,
            "similarity": 1.0,
            "trap_type": "safe_official_resource",
            "text": "Microsoft careers portal",
        }
        with patch(
            "engines.vision_qr_engine.find_user_trained_match",
            return_value=fake_user_match,
        ):
            res = self.engine.analyze(image_bytes=img, file_name="msft_verified.png")

        self.assertEqual(res["verdict"], "SAFE")
        self.assertGreaterEqual(res["confidence"], 0.85)
        self.assertEqual(res["ml_classification"]["ml_verdict"], "SAFE")
        self.assertEqual(res["ml_classification"]["training_sample_similarity"], 1.0)
        self.assertFalse(res["ml_classification"]["similarity_is_proof"])
        self.assertTrue(res["verification_result"]["official_source_verified"])
        self.assertEqual(res["verification_result"]["claim_support_status"], "SUPPORTS")

    def test_j_safe_signature_match_without_official_verification_returns_needs_context(
        self,
    ) -> None:
        img = _make_qr_with_banner_png(
            "Event Pass Desk 7",
            ["Apex Vertex Labs Campus Internship Drive 2026"],
        )
        fake_user_match = {
            "matched": True,
            "label": 0,
            "similarity": 1.0,
            "trap_type": "safe_official_resource",
            "text": "Apex Vertex Labs Campus Internship Drive 2026",
        }
        with patch(
            "engines.vision_qr_engine.find_user_trained_match",
            return_value=fake_user_match,
        ):
            res = self.engine.analyze(image_bytes=img, file_name="safe_unverified.png")

        # SAFE training similarity (100%) must NEVER override DOES_NOT_ESTABLISH / UNVERIFIED_NO_OFFICIAL_LINK
        self.assertEqual(res["verdict"], "NEEDS_CONTEXT")
        self.assertNotEqual(res["verdict"], "SAFE")
        self.assertLess(res["risk_score"], 35.0)
        self.assertEqual(res["ml_classification"]["ml_verdict"], "SAFE")
        self.assertEqual(res["ml_classification"]["training_sample_similarity"], 1.0)
        self.assertFalse(res["ml_classification"]["similarity_is_proof"])
        self.assertLessEqual(res["confidence"], 0.55)
        self.assertFalse(res["verification_result"]["official_source_verified"])
        self.assertEqual(
            res["company_check"]["claim_support_status"], "DOES_NOT_ESTABLISH"
        )
        self.assertEqual(
            res["company_check"]["link_alignment"], "UNVERIFIED_NO_OFFICIAL_LINK"
        )
        self.assertIsNotNone(res["verification_result"]["limitation"])
        self.assertTrue(res["verdict_explanation"]["missing_information"])

    def test_k_suspicious_signature_match_with_benign_content_not_marked_malicious(
        self,
    ) -> None:
        img = _make_qr_with_banner_png(
            "Welcome to Annual Tech Symposium",
            ["Student Volunteer Schedule for Friday Auditorium Session"],
        )
        mock_ml = {
            "verdict": "SUSPICIOUS",
            "scam_probability": 0.52,
            "detected_trap_type": "fake_job_internship_trap",
            "top_learned_signals": ["session"],
            "metrics": None,
        }
        with patch(
            "engines.vision_qr_engine.predict_url_matter",
            return_value=mock_ml,
        ):
            res = self.engine.analyze(image_bytes=img, file_name="suspicious_benign.png")

        self.assertEqual(res["verdict"], "NEEDS_CONTEXT")
        self.assertNotIn(res["verdict"], ("CRITICAL SCAM", "SUSPICIOUS"))
        self.assertLess(res["risk_score"], 35.0)
        self.assertEqual(res["ml_classification"]["ml_verdict"], "SUSPICIOUS")
        self.assertFalse(res["verification_result"]["official_source_verified"])

    def test_l_unknown_company_with_benign_content_returns_needs_context(self) -> None:
        img = _make_qr_with_banner_png(
            "Booth 14 Career Fair",
            ["NovaSpark Systems Graduate Trainee Walk-in Notice"],
        )
        res = self.engine.analyze(image_bytes=img, file_name="unknown_company.png")

        self.assertEqual(res["verdict"], "NEEDS_CONTEXT")
        self.assertNotIn(res["verdict"], ("CRITICAL SCAM", "SUSPICIOUS"))
        self.assertLess(res["risk_score"], 35.0)
        self.assertEqual(
            res["company_check"]["claim_support_status"], "DOES_NOT_ESTABLISH"
        )
        self.assertIsNotNone(res["verification_result"]["limitation"])

    def test_n_official_college_urls_verified_safe(self) -> None:
        iitb_img = _make_qr_with_banner_png(
            "https://www.iitb.ac.in/en/events/techfest",
            ["IIT Bombay TechFest Workshop Registration Notice"],
        )
        res_iitb = self.engine.analyze(image_bytes=iitb_img, file_name="iitb_official.png")
        self.assertEqual(res_iitb["verdict"], "SAFE")
        self.assertLess(res_iitb["risk_score"], 15.0)
        self.assertEqual(
            res_iitb["url_evidence"][0]["domain_category"], "OFFICIAL_COLLEGE_DOMAIN"
        )
        self.assertTrue(res_iitb["url_evidence"][0]["ownership_reputation_verified"])
        self.assertEqual(res_iitb["company_check"]["claim_support_status"], "SUPPORTS")
        self.assertIn("IIT Bombay", res_iitb["institutional_verification"]["verified_institutions"])
        self.assertIn("event", res_iitb["institutional_verification"]["context_types"])

        nitw_qr = _encode_png(_make_qr_array("https://www.nitw.ac.in/exams"))
        res_nitw = self.engine.analyze(image_bytes=nitw_qr, file_name="nitw_official.png")
        self.assertEqual(res_nitw["verdict"], "SAFE")
        self.assertEqual(
            res_nitw["url_evidence"][0]["domain_category"], "OFFICIAL_COLLEGE_DOMAIN"
        )
        self.assertIn("NIT Warangal", res_nitw["institutional_verification"]["verified_institutions"])

    def test_o_legitimate_third_party_college_registrations_not_marked_fraud(self) -> None:
        unstop_img = _make_qr_with_banner_png(
            "https://unstop.com/hackathons/iitb-techfest",
            ["IIT Bombay TechFest Hackathon Registration"],
        )
        res_unstop = self.engine.analyze(image_bytes=unstop_img, file_name="unstop_event.png")
        self.assertEqual(res_unstop["verdict"], "NEEDS_CONTEXT")
        self.assertNotIn(res_unstop["verdict"], ("CRITICAL SCAM", "SUSPICIOUS"))
        self.assertLess(res_unstop["risk_score"], 30.0)
        self.assertEqual(
            res_unstop["url_evidence"][0]["domain_category"],
            "THIRD_PARTY_REGISTRATION_PLATFORM",
        )
        self.assertEqual(
            res_unstop["company_check"]["link_alignment"],
            "THIRD_PARTY_REGISTRATION_PLATFORM",
        )
        self.assertEqual(
            res_unstop["company_check"]["claim_support_status"], "DOES_NOT_ESTABLISH"
        )
        self.assertEqual(
            res_unstop["institutional_verification"]["ownership_status"],
            "THIRD_PARTY_REGISTRATION_PLATFORM",
        )

        forms_img = _make_qr_with_banner_png(
            "https://forms.gle/campusWorkshop2026",
            ["NIT Warangal Annual Robotics Workshop Event"],
        )
        res_forms = self.engine.analyze(image_bytes=forms_img, file_name="college_forms.png")
        self.assertEqual(res_forms["verdict"], "NEEDS_CONTEXT")
        self.assertNotIn(res_forms["verdict"], ("CRITICAL SCAM", "SUSPICIOUS"))
        self.assertEqual(
            res_forms["url_evidence"][0]["domain_category"],
            "THIRD_PARTY_REGISTRATION_PLATFORM",
        )

    def test_p_unknown_college_links_return_needs_context_never_safe(self) -> None:
        unk_college_img = _make_qr_with_banner_png(
            "https://deccan-horizon-exam.example/schedule",
            ["Deccan Horizon College Examination Hall Ticket Portal"],
        )
        res = self.engine.analyze(image_bytes=unk_college_img, file_name="unknown_college.png")
        self.assertEqual(res["verdict"], "NEEDS_CONTEXT")
        self.assertNotEqual(res["verdict"], "SAFE")
        self.assertNotIn(res["verdict"], ("CRITICAL SCAM", "SUSPICIOUS"))
        self.assertIn("examination", res["institutional_verification"]["context_types"])
        self.assertTrue(res["institutional_verification"]["extracted_institutions"])
        self.assertEqual(res["institutional_verification"]["verified_institutions"], [])
        self.assertEqual(
            res["company_check"]["claim_support_status"], "DOES_NOT_ESTABLISH"
        )

        # Unlisted .ac.in domain must NOT fabricate KB verification
        unlisted_ac = _make_qr_with_banner_png(
            "https://greenfield-inst.ac.in/scholarship",
            ["Greenfield Institute Merit Scholarship Notice"],
        )
        res_ac = self.engine.analyze(image_bytes=unlisted_ac, file_name="unlisted_ac.png")
        self.assertEqual(res_ac["verdict"], "NEEDS_CONTEXT")
        self.assertIn("scholarship", res_ac["institutional_verification"]["context_types"])
        self.assertEqual(res_ac["institutional_verification"]["verified_institutions"], [])

    def test_q_college_impersonation_urls_detected_as_scam(self) -> None:
        spoof1 = _make_qr_with_banner_png(
            "https://iitb.ac.in.verify-fee.xyz/pay",
            ["IIT Bombay Merit Scholarship Portal"],
        )
        res1 = self.engine.analyze(image_bytes=spoof1, file_name="iitb_spoof.png")
        self.assertEqual(res1["verdict"], "CRITICAL SCAM")
        self.assertEqual(res1["company_check"]["claim_support_status"], "CONTRADICTS")
        self.assertEqual(res1["company_check"]["link_alignment"], "MISMATCH")

        spoof2 = _encode_png(_make_qr_array("https://nitw-scholarship-claim.xyz/verify"))
        res2 = self.engine.analyze(image_bytes=spoof2, file_name="nitw_spoof.png")
        self.assertEqual(res2["verdict"], "CRITICAL SCAM")
        self.assertEqual(res2["company_check"]["link_alignment"], "MISMATCH")
        self.assertTrue(res2["url_evidence"][0]["brand_impersonation_indicators"])

    def test_r_active_learning_scam_safe_restart_and_qr_inference(self) -> None:
        from engines.url_matter_classifier import (
            DATA_PATH,
            METRICS_PATH,
            MODEL_PATH,
            UrlMatterClassifier,
            train_on_url_matter_feedback,
            url_matter_classifier,
        )

        orig_data = DATA_PATH.read_bytes()
        orig_model = MODEL_PATH.read_bytes() if MODEL_PATH.exists() else None
        orig_metrics = METRICS_PATH.read_bytes() if METRICS_PATH.exists() else None

        test_scam_url = "https://probe-scam-qr-demo.example/claim-now"
        test_safe_url = "https://probe-safe-qr-demo.example/poster"
        try:
            # 1) Train QR URL as SCAM -> verify training_status, version bump, and next QR prediction
            scam_res = train_on_url_matter_feedback(text=test_scam_url, label=1)
            self.assertEqual(scam_res["status"], "retrained")
            ts_scam = scam_res["training_status"]
            self.assertTrue(ts_scam["feedback_received"])
            self.assertTrue(ts_scam["feedback_saved"])
            self.assertTrue(ts_scam["model_retrained"])
            self.assertTrue(ts_scam["model_version_updated"])
            self.assertTrue(ts_scam["updated_model_loaded"])
            self.assertEqual(ts_scam["total_samples"], ts_scam["unique_samples"])
            self.assertEqual(ts_scam["duplicate_count"], 0)

            scam_qr_banner = _make_qr_with_banner_png(
                test_scam_url,
                ["Campus Tech Summit Registration"],
            )
            after_scam = self.engine.analyze(image_bytes=scam_qr_banner, file_name="trained_scam.png")
            self.assertEqual(after_scam["verdict"], "CRITICAL SCAM")
            self.assertEqual(after_scam["ml_classification"]["ml_verdict"], "SCAM_TRAP")
            self.assertEqual(after_scam["ml_classification"]["training_sample_label"], "SCAM")
            self.assertEqual(
                after_scam["ml_classification"]["model_version"], ts_scam["model_version"]
            )
            self.assertTrue(after_scam["ml_classification"]["updated_model_used"])

            # 2) Train unverified QR URL as SAFE -> updated model predicts SAFE, while NEEDS_CONTEXT stays honest
            safe_res = train_on_url_matter_feedback(text=test_safe_url, label=0)
            ts_safe = safe_res["training_status"]
            self.assertTrue(ts_safe["model_version_updated"])
            self.assertNotEqual(ts_safe["model_version"], ts_scam["model_version"])

            safe_qr = _encode_png(_make_qr_array(test_safe_url))
            after_safe = self.engine.analyze(image_bytes=safe_qr, file_name="trained_safe.png")
            self.assertEqual(after_safe["ml_classification"]["ml_verdict"], "SAFE")
            self.assertEqual(after_safe["ml_classification"]["training_sample_label"], "SAFE")
            self.assertEqual(
                after_safe["ml_classification"]["model_version"], ts_safe["model_version"]
            )
            self.assertTrue(after_safe["ml_classification"]["updated_model_used"])
            # Unverified external domain still stays NEEDS_CONTEXT rather than forcing SAFE
            self.assertEqual(after_safe["verdict"], "NEEDS_CONTEXT")

            # 3) Simulate backend restart: fresh classifier loads persisted .joblib + dataset from disk
            restarted_clf = UrlMatterClassifier(model_path=MODEL_PATH)
            self.assertEqual(
                restarted_clf.get_stats()["model_version"], ts_safe["model_version"]
            )
            restarted_pred = restarted_clf.predict(text=test_scam_url)
            self.assertEqual(restarted_pred["verdict"], "SCAM_TRAP")
            self.assertEqual(restarted_pred["model_version"], ts_safe["model_version"])
        finally:
            DATA_PATH.write_bytes(orig_data)
            if orig_model is not None:
                MODEL_PATH.write_bytes(orig_model)
            if orig_metrics is not None:
                METRICS_PATH.write_bytes(orig_metrics)
            url_matter_classifier.reload()

    def test_s_two_qrs_google_and_forms_gle_no_mismatch_no_inferred_hiring(self) -> None:
        # Mixed-scale 2-QR poster: Google root + forms.gle link (exact user-reported scenario)
        q1 = _make_qr_array("https://www.google.com/", box_size=180, border=24)
        q2 = _make_qr_array("https://forms.gle/P5LgtPZEpkM5ZK377", box_size=260, border=28)
        max_h = max(q1.shape[0], q2.shape[0])

        def _pad_v(arr: np.ndarray, h_target: int) -> np.ndarray:
            if arr.shape[0] >= h_target:
                return arr
            return cv2.copyMakeBorder(
                arr, 0, h_target - arr.shape[0], 0, 0, cv2.BORDER_CONSTANT, value=255
            )

        spacer = np.full((max_h, 60), 255, dtype=np.uint8)
        poster_2qr = _encode_png(np.hstack([_pad_v(q1, max_h), spacer, _pad_v(q2, max_h)]))
        res = self.engine.analyze(image_bytes=poster_2qr, file_name="google_plus_forms.png")

        self.assertEqual(res["qr_evidence"]["decoded_count"], 2)
        self.assertEqual(res["qr_evidence"]["total_detected_count"], 2)
        self.assertEqual(len(res["url_evidence"]), 2)

        by_host = {ue["hostname"]: ue for ue in res["url_evidence"]}
        self.assertEqual(by_host["www.google.com"]["domain_category"], "VERIFIED_OFFICIAL_DOMAIN")
        self.assertTrue(by_host["www.google.com"]["ownership_reputation_verified"])
        self.assertEqual(
            by_host["forms.gle"]["domain_category"], "THIRD_PARTY_REGISTRATION_PLATFORM"
        )
        self.assertEqual(
            by_host["forms.gle"]["platform_owner"], "Google Forms (Google LLC)"
        )
        self.assertFalse(by_host["forms.gle"]["ownership_reputation_verified"])

        # Neither Google brand mismatch nor inferred Google hiring claim may appear
        self.assertNotEqual(res["company_check"]["link_alignment"], "MISMATCH")
        self.assertEqual(res["verdict"], "NEEDS_CONTEXT")
        joined = " ".join(res["reasons"] + res["company_check"].get("retrieved_notes", [])).lower()
        self.assertNotIn("brand/domain mismatch", joined)
        self.assertNotIn("brand/institution mismatch", joined)
        self.assertNotIn("careers.google.com", joined)

        # College event context with Google Forms must also stay NEEDS_CONTEXT (never scam/mismatch)
        res_college = self.engine.analyze(
            image_bytes=poster_2qr,
            file_name="college_forms.png",
            context_text="IIT Bombay Symposium Event Registration via Google Forms",
        )
        self.assertEqual(res_college["qr_evidence"]["decoded_count"], 2)
        self.assertEqual(res_college["verdict"], "NEEDS_CONTEXT")
        self.assertNotIn(res_college["verdict"], ("CRITICAL SCAM", "SUSPICIOUS"))
        self.assertNotEqual(res_college["company_check"]["link_alignment"], "MISMATCH")

    def test_t_three_and_four_qr_codes_detected_and_decoded_independently(self) -> None:
        q1 = _make_qr_array("https://www.google.com/", box_size=180, border=24)
        q2 = _make_qr_array("https://www.iitb.ac.in/", box_size=220, border=24)
        q3 = _make_qr_array("https://forms.gle/P5LgtPZEpkM5ZK377", box_size=260, border=26)
        max_h = max(q1.shape[0], q2.shape[0], q3.shape[0])

        def _pad_v(arr: np.ndarray, h_target: int) -> np.ndarray:
            if arr.shape[0] >= h_target:
                return arr
            return cv2.copyMakeBorder(
                arr, 0, h_target - arr.shape[0], 0, 0, cv2.BORDER_CONSTANT, value=255
            )

        gap = np.full((max_h, 45), 255, dtype=np.uint8)
        three_qr_img = _encode_png(
            np.hstack([_pad_v(q1, max_h), gap, _pad_v(q2, max_h), gap, _pad_v(q3, max_h)])
        )
        res3 = self.engine.analyze(image_bytes=three_qr_img, file_name="three_qrs.png")
        self.assertEqual(res3["qr_evidence"]["decoded_count"], 3)
        self.assertEqual(res3["qr_evidence"]["total_detected_count"], 3)
        self.assertEqual(len(res3["qr_codes"]), 3)
        self.assertEqual(len(res3["url_evidence"]), 3)

        # 2x2 grid of 4 distinct QRs (URL, official college URL, plain text, UPI URI)
        q4 = _make_qr_array("Booth 42 Pass", box_size=220, border=24)
        max_w = max(q1.shape[1], q2.shape[1], q3.shape[1], q4.shape[1])
        max_h2 = max(q1.shape[0], q2.shape[0], q3.shape[0], q4.shape[0])

        def _pad_box(arr: np.ndarray) -> np.ndarray:
            return cv2.copyMakeBorder(
                arr,
                0,
                max_h2 - arr.shape[0],
                0,
                max_w - arr.shape[1],
                cv2.BORDER_CONSTANT,
                value=255,
            )

        row_top = np.hstack([_pad_box(q1), np.full((max_h2, 40), 255, dtype=np.uint8), _pad_box(q2)])
        row_bot = np.hstack([_pad_box(q3), np.full((max_h2, 40), 255, dtype=np.uint8), _pad_box(q4)])
        v_gap = np.full((40, row_top.shape[1]), 255, dtype=np.uint8)
        four_qr_img = _encode_png(np.vstack([row_top, v_gap, row_bot]))
        res4 = self.engine.analyze(image_bytes=four_qr_img, file_name="four_qrs.png")
        self.assertEqual(res4["qr_evidence"]["decoded_count"], 4)
        self.assertEqual(res4["qr_evidence"]["total_detected_count"], 4)
        self.assertEqual(len(res4["qr_codes"]), 4)

    def test_m_fastapi_visual_qr_route_registered_and_payload_contract(self) -> None:
        # Verify the /api/scan/visual-qr route handler in main.py delegates cleanly without breaking schema
        import ast

        main_src = (BACKEND_DIR / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(main_src)
        found_route = False
        for node in ast.walk(tree):
            if isinstance(node, ast.AsyncFunctionDef) and node.name == "scan_visual_qr":
                found_route = True
                break
        self.assertTrue(found_route, "/api/scan/visual-qr handler missing from main.py")

        img = _encode_png(_make_qr_array("https://www.google.com"))
        body = self.engine.analyze(image_bytes=img, file_name="google.png")
        self.assertEqual(body["verdict"], "SAFE")
        self.assertIn("qr_evidence", body)
        self.assertIn("url_evidence", body)
        self.assertIn("ocr_evidence", body)
        self.assertIn("image_forensics", body)
        self.assertIn("verdict_explanation", body)
        self.assertIn("ml_classification", body)
        self.assertIn("verification_result", body)
        self.assertIn("evidence_items", body)


if __name__ == "__main__":
    unittest.main()
