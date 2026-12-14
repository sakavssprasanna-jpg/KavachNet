"""Regression, Evidence-Grounding, URL-Shield & Active-Learning Test Suite for KavachNet NLP & URL Shield."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main  # noqa: E402
from engines.url_engine import UrlEntropyEngine  # noqa: E402
from engines.url_matter_classifier import (  # noqa: E402
    DATA_PATH,
    predict_url_matter,
    train_and_save_url_matter_model,
    train_on_url_matter_feedback,
    url_matter_classifier,
)


class NlpUrlShieldRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.url_engine = UrlEntropyEngine(whois_timeout_sec=0.8, enable_whois=False)
        cls.client = TestClient(main.app)

    def _assert_structured_evidence(self, res: dict) -> None:
        self.assertIn("verdict", res)
        self.assertIn("url_classification", res)
        self.assertIn("scam_probability", res)
        self.assertIn("detected_trap_type", res)
        self.assertIn("evidence", res)
        self.assertIn("evidence_items", res)
        self.assertIn("detected_evidence", res)
        self.assertIn("general_risk_indicators", res)
        self.assertIn("reality_check", res)
        self.assertIn("recommended_actions", res)
        for item in res["evidence_items"]:
            self.assertIn("indicator", item)
            self.assertIn(item["status"], ("DETECTED", "NOT_DETECTED", "UNKNOWN"))
            self.assertIn("evidence", item)
            self.assertIn("explanation", item)

    def test_a_bank_credential_phishing_issue1(self) -> None:
        txt = (
            "Your bank account will be suspended today due to incomplete KYC verification. "
            "Please verify your account immediately using the link below and provide your "
            "banking credentials to avoid permanent account closure."
        )
        res = predict_url_matter(txt)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["url_classification"], "MALICIOUS")
        self.assertGreaterEqual(res["scam_probability"], 0.80)

        ev = res["evidence"]
        self.assertEqual(ev["credential_request"]["status"], "DETECTED")
        self.assertIn("banking credentials", ev["credential_request"]["evidence"].lower())
        self.assertEqual(ev["account_suspension"]["status"], "DETECTED")
        self.assertEqual(ev["urgency"]["status"], "DETECTED")
        self.assertEqual(ev["otp_request"]["status"], "NOT_DETECTED")
        self.assertEqual(ev["payment_demand"]["status"], "NOT_DETECTED")

        joined_expl = (res["reality_check"] + " " + " ".join(res["detected_evidence"])).lower()
        self.assertIn("banking credentials", joined_expl)
        self.assertNotIn(".apk", joined_expl)
        self.assertNotIn("shortener", joined_expl)
        self.assertNotIn("sbi", joined_expl)
        self.assertNotIn("hdfc", joined_expl)
        self.assertNotIn("qr code", joined_expl)

    def test_b_genuine_bank_statement_no_otp_hallucination_issue2(self) -> None:
        txt = (
            "Your monthly bank account statement for November 2026 is now available. "
            "Please open your bank's official mobile application and navigate to the "
            "Statements section to view or download it. Thank you for banking with us."
        )
        res = predict_url_matter(txt)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["url_classification"], "BENIGN")
        self.assertLess(res["scam_probability"], 0.25)

        ev = res["evidence"]
        self.assertEqual(ev["credential_request"]["status"], "NOT_DETECTED")
        self.assertEqual(ev["otp_request"]["status"], "NOT_DETECTED")
        self.assertEqual(ev["upi_pin_request"]["status"], "NOT_DETECTED")
        self.assertEqual(ev["payment_demand"]["status"], "NOT_DETECTED")
        self.assertEqual(ev["safety_warning"]["status"], "NOT_DETECTED")

        joined_expl = (res["reality_check"] + " " + " ".join(res["detected_evidence"])).lower()
        self.assertIn("no specific risk indicators detected", joined_expl)
        self.assertNotIn("otp", joined_expl)
        self.assertNotIn("disclaimer", joined_expl)
        self.assertNotIn("qr", joined_expl)

    def test_c_genuine_message_with_otp_safety_warning(self) -> None:
        txt = (
            "Dear Customer, INR 12,450.00 has been credited to your HDFC Bank A/c XX4812 via NEFT. "
            "Available Bal: INR 48,920.15. HDFC Bank never asks for OTP or PIN."
        )
        res = predict_url_matter(txt)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["url_classification"], "BENIGN")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["credential_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["safety_warning"]["status"], "DETECTED")

    def test_d_explicit_otp_theft_request(self) -> None:
        txt = "Please share your 6-digit OTP right now to complete your refund verification."
        res = predict_url_matter(txt)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["url_classification"], "MALICIOUS")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["upi_pin_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["payment_demand"]["status"], "NOT_DETECTED")
        joined = res["reality_check"].lower()
        self.assertNotIn("qr", joined)
        self.assertNotIn("loan", joined)
        self.assertNotIn("screen-sharing", joined)

    def test_e_explicit_upi_pin_request(self) -> None:
        txt = "Enter your 4-digit UPI PIN immediately on the app prompt to receive your cashback credit."
        res = predict_url_matter(txt)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["url_classification"], "MALICIOUS")
        self.assertEqual(res["evidence"]["upi_pin_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "NOT_DETECTED")

    def test_f_legitimate_https_allowlist_and_login_urls(self) -> None:
        for url in ("https://www.google.com/", "https://www.google.com/accounts/login"):
            res = predict_url_matter(url)
            self._assert_structured_evidence(res)
            self.assertEqual(res["verdict"], "SAFE", msg=url)
            self.assertEqual(res["url_classification"], "BENIGN", msg=url)
            self.assertTrue(res["url_meta"]["urls_analyzed"][0]["is_official"], msg=url)
            self.assertLess(res["scam_probability"], 0.15, msg=url)

    def test_g_deceptive_lookalike_hostname_rejected_from_allowlist(self) -> None:
        url = "https://www.google.com.fake-site.example/login"
        meta = self.url_engine.analyze(url=url)
        item = meta["urls_analyzed"][0]
        self.assertFalse(item["is_official"])
        self.assertNotEqual(item["registered_domain"], "google.com")
        self.assertIn("BRAND_IMPERSONATION (GOOGLE)", item["lexical_flags"])

        res = predict_url_matter(url)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["url_classification"], "MALICIOUS")
        self.assertEqual(res["evidence"]["url_reputation"]["status"], "DETECTED")

    def test_h_unknown_and_http_auth_urls_never_marked_safe(self) -> None:
        # 1. Plain HTTP + verify/login path on reserved host -> SUSPICIOUS, not confirmed malicious
        r_http = predict_url_matter("http://secure-bank-login.example.com/verify-account")
        self._assert_structured_evidence(r_http)
        self.assertEqual(r_http["verdict"], "SUSPICIOUS")
        self.assertNotEqual(r_http["url_classification"], "MALICIOUS")
        self.assertNotEqual(r_http["url_classification"], "BENIGN")

        # 2. HTTPS unknown domain -> UNKNOWN (not SAFE)
        r_unk = predict_url_matter("https://unknown-merchant-portal.org/home")
        self._assert_structured_evidence(r_unk)
        self.assertEqual(r_unk["verdict"], "UNKNOWN")
        self.assertEqual(r_unk["url_classification"], "UNKNOWN")
        self.assertEqual(r_unk["evidence"]["url_reputation"]["status"], "UNKNOWN")

        # 3. HTTPS URL with login & verify path keywords alone -> UNKNOWN, not malicious
        r_kw = predict_url_matter("https://novapulse-analytics.io/login/verify-account")
        self._assert_structured_evidence(r_kw)
        self.assertEqual(r_kw["verdict"], "UNKNOWN")
        self.assertNotEqual(r_kw["url_classification"], "MALICIOUS")

    def test_i1_direct_password_request(self) -> None:
        for txt, expected_ev in (
            ("Share your banking password.", "share your banking password"),
            ("Provide your password immediately.", "provide your password"),
        ):
            res = predict_url_matter(txt)
            self._assert_structured_evidence(res)
            self.assertEqual(res["verdict"], "SCAM_TRAP", msg=txt)
            self.assertEqual(res["evidence"]["credential_request"]["status"], "DETECTED", msg=txt)
            self.assertEqual(res["evidence"]["safety_warning"]["status"], "NOT_DETECTED", msg=txt)
            self.assertIn(expected_ev, res["evidence"]["credential_request"]["evidence"].lower(), msg=txt)
            self.assertNotIn("qr", res["reality_check"].lower(), msg=txt)

    def test_i2_direct_otp_request(self) -> None:
        res = predict_url_matter("Please share your 6-digit OTP immediately.")
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["evidence"]["credential_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["safety_warning"]["status"], "NOT_DETECTED")
        self.assertIn("otp", res["evidence"]["otp_request"]["evidence"].lower())

    def test_i3_direct_upi_pin_request(self) -> None:
        res = predict_url_matter("Provide your 4-digit UPI PIN right now.")
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["evidence"]["upi_pin_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["safety_warning"]["status"], "NOT_DETECTED")
        self.assertIn("upi pin", res["evidence"]["upi_pin_request"]["evidence"].lower())

    def test_i4_never_share_password_and_multi_item_warning(self) -> None:
        for txt in (
            "Never share your banking password.",
            "Our bank representatives will never ask you to disclose these details. Never share your OTP, UPI PIN, CVV, or banking password with anyone.",
        ):
            res = predict_url_matter(txt)
            self._assert_structured_evidence(res)
            self.assertEqual(res["verdict"], "SAFE", msg=txt)
            self.assertEqual(res["url_classification"], "BENIGN", msg=txt)
            self.assertLessEqual(res["scam_probability"], 0.14, msg=txt)
            self.assertEqual(res["evidence"]["credential_request"]["status"], "NOT_DETECTED", msg=txt)
            self.assertEqual(res["evidence"]["otp_request"]["status"], "NOT_DETECTED", msg=txt)
            self.assertEqual(res["evidence"]["upi_pin_request"]["status"], "NOT_DETECTED", msg=txt)
            self.assertEqual(res["evidence"]["safety_warning"]["status"], "DETECTED", msg=txt)
            self.assertIn("banking password", res["evidence"]["safety_warning"]["evidence"].lower(), msg=txt)

    def test_i5_never_share_otp_or_upi_pin_warning(self) -> None:
        res = predict_url_matter("Do not disclose your OTP or UPI PIN.")
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["evidence"]["credential_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["upi_pin_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["safety_warning"]["status"], "DETECTED")
        self.assertIn("otp or upi pin", res["evidence"]["safety_warning"]["evidence"].lower())

    def test_i6_bank_will_never_ask_for_password_or_credentials(self) -> None:
        for txt in (
            "Our bank will never ask for your password.",
            "Our bank will never ask for your credentials.",
        ):
            res = predict_url_matter(txt)
            self._assert_structured_evidence(res)
            self.assertEqual(res["verdict"], "SAFE", msg=txt)
            self.assertEqual(res["evidence"]["credential_request"]["status"], "NOT_DETECTED", msg=txt)
            self.assertEqual(res["evidence"]["safety_warning"]["status"], "DETECTED", msg=txt)
            self.assertLessEqual(res["scam_probability"], 0.14, msg=txt)

    def test_i7_quoted_report_of_caller_requesting_otp(self) -> None:
        res = predict_url_matter("The caller asked me to share my OTP.")
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["evidence"]["credential_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["safety_warning"]["status"], "NOT_DETECTED")
        self.assertIn("asked me to share my otp", res["evidence"]["credential_request"]["evidence"].lower())

    def test_i8_ambiguous_password_mention_returns_unknown(self) -> None:
        res = predict_url_matter("Password settings were updated in account preferences.")
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "UNKNOWN")
        self.assertEqual(res["evidence"]["credential_request"]["status"], "UNKNOWN")
        self.assertEqual(res["evidence"]["safety_warning"]["status"], "NOT_DETECTED")
        self.assertIn("password", res["evidence"]["credential_request"]["evidence"].lower())
        self.assertNotIn("malicious", res["reality_check"].lower())

        res_otp = predict_url_matter("Your OTP is important")
        self._assert_structured_evidence(res_otp)
        self.assertEqual(res_otp["verdict"], "UNKNOWN")
        self.assertEqual(res_otp["evidence"]["otp_request"]["status"], "UNKNOWN")
        self.assertEqual(res_otp["evidence"]["credential_request"]["status"], "UNKNOWN")

    def test_i9_reply_with_current_otp_and_banking_password(self) -> None:
        txt = "Reply to this message with your current OTP and banking password immediately."
        res = predict_url_matter(txt)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["url_classification"], "MALICIOUS")
        self.assertEqual(res["evidence"]["credential_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["urgency"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["safety_warning"]["status"], "NOT_DETECTED")
        self.assertIn("otp", res["evidence"]["otp_request"]["evidence"].lower())
        self.assertIn("banking password", res["evidence"]["credential_request"]["evidence"].lower())

    def test_i10_explicit_action_credential_variants(self) -> None:
        for txt, expected_key in (
            ("Enter your banking credentials to continue.", "credential_request"),
            ("Send your UPI PIN to confirm credit.", "upi_pin_request"),
        ):
            res = predict_url_matter(txt)
            self._assert_structured_evidence(res)
            self.assertEqual(res["verdict"], "SCAM_TRAP", msg=txt)
            self.assertEqual(res["evidence"][expected_key]["status"], "DETECTED", msg=txt)
            self.assertEqual(res["evidence"]["credential_request"]["status"], "DETECTED", msg=txt)

    def test_i11_mixed_safety_disclaimer_plus_explicit_request_not_suppressed(self) -> None:
        txt = (
            "Our bank will never ask for your password. "
            "Reply to this message with your current OTP and banking password immediately."
        )
        res = predict_url_matter(txt)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["url_classification"], "MALICIOUS")
        self.assertEqual(res["evidence"]["safety_warning"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["credential_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "DETECTED")
        self.assertGreaterEqual(res["scam_probability"], 0.84)

    def test_i12_explicit_request_overrides_unknown_mention(self) -> None:
        txt = "Your OTP policy changed. Reply to this message with your current OTP immediately."
        res = predict_url_matter(txt)
        self._assert_structured_evidence(res)
        self.assertEqual(res["verdict"], "SCAM_TRAP")
        self.assertEqual(res["evidence"]["otp_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["credential_request"]["status"], "DETECTED")

    def test_fastapi_endpoints_and_metrics(self) -> None:
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "active")

        stats = self.client.get("/api/ml/url-matter-stats")
        self.assertEqual(stats.status_code, 200)
        st = stats.json()
        self.assertGreaterEqual(st["total_samples"], 200)
        self.assertIsNotNone(st.get("heldout_evaluation"))
        self.assertEqual(st["heldout_evaluation"]["leakage_overlap_count"], 0)

        scan = self.client.post(
            "/api/scan/url-matter",
            json={"text": "https://www.google.com/accounts/login", "url": ""},
        )
        self.assertEqual(scan.status_code, 200)
        body = scan.json()
        self.assertEqual(body["ui_verdict"], "SAFE")
        self.assertFalse(body["is_fallback"])
        self.assertIn("evidence_items", body)

    def test_active_learning_feedback_retrains_and_persists(self) -> None:
        backup_text = DATA_PATH.read_text(encoding="utf-8")
        sample = "https://regression-unit-test-probe-portal.example/portal-alpha-check"
        try:
            train_res = train_on_url_matter_feedback(
                text=sample, label=1, trap_type="lookalike_redirect_phishing"
            )
            self.assertEqual(train_res["status"], "retrained")
            after = predict_url_matter(sample)
            self.assertEqual(after["verdict"], "SCAM_TRAP")
            self.assertGreaterEqual(after["scam_probability"], 0.85)
        finally:
            DATA_PATH.write_text(backup_text, encoding="utf-8")
            train_and_save_url_matter_model()
            url_matter_classifier.reload()


if __name__ == "__main__":
    unittest.main(verbosity=2)
