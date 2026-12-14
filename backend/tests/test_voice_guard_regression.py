"""Regression & Active-Learning Test Suite for KavachNet Voice Guard."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from engines.call_classifier import (  # noqa: E402
    DATA_PATH,
    get_shared_classifier,
    train_call_feedback,
    train_model_from_dataset,
)
from engines.voice_engine import VoiceGuardEngine  # noqa: E402


class VoiceGuardRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = VoiceGuardEngine()

    def _assert_common_contract(self, res: dict) -> None:
        self.assertIn("verdict", res)
        self.assertIn("ml_verdict", res)
        self.assertIn("call_category", res)
        self.assertIn("evidence", res)
        self.assertEqual(len(res["call_progression"]), 3)
        self.assertGreaterEqual(len(res["trap_check_questions"]), 3)
        self.assertGreaterEqual(len(res["end_of_call_actions"]), 1)
        self.assertIn("model_confidence", res)
        self.assertIn("rule_risk_score", res)

    def test_a_genuine_hr_interview_scheduling(self) -> None:
        txt = (
            "Hi, this is Neha from Infosys HR calling regarding your Naukri profile for the Software Engineer role. "
            "We want to schedule your face-to-face interview round at our Hyderabad office tomorrow at 11 AM. "
            "Could you confirm your current CTC, expected CTC, notice period, and openness to relocation? "
            "I will send the official corporate email calendar invite right after this call."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["ml_verdict"], "REAL_CALL")
        self.assertIn("Naukri", res["call_category"])
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "NOT_DETECTED")
        self.assertTrue(all(s["status"] == "safe" for s in res["call_progression"]))

    def test_b_fake_recruitment_security_deposit(self) -> None:
        txt = (
            "Hello, calling from Naukri placement desk regarding your profile. "
            "We shortlisted you for an HR interview round. "
            "To book your interview slot tomorrow, please pay Rs 2,500 as a refundable interview security deposit via UPI right now."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "CRITICAL SCAM")
        self.assertEqual(res["ml_verdict"], "FAKE_CALL")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["call_progression"][2]["status"], "danger")
        joined_why = " ".join(res["why_fake"]).lower()
        self.assertIn("security deposit", joined_why)
        self.assertNotIn("otp", joined_why)
        self.assertNotIn("qr", joined_why)

    def test_c_genuine_interview_no_payment(self) -> None:
        txt = (
            "Hello, this is Ritu from Zoho recruiting. Thank you for applying on our careers portal; "
            "we would like to schedule your system design interview next week. "
            "No registration fee or deposit is required at any stage."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["ml_verdict"], "REAL_CALL")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["genuine_recruitment_context"]["status"], "DETECTED")

    def test_d_fake_otp_upi_pin_qr_without_security_deposit(self) -> None:
        txt = (
            "Hello, this is HDFC bank KYC desk. Your account will be blocked tonight unless you "
            "share your 6-digit OTP and scan this QR code on WhatsApp with your UPI PIN to complete KYC verification."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "CRITICAL SCAM")
        self.assertEqual(res["ml_verdict"], "FAKE_CALL")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["upi_pin_qr_trap"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "NOT_DETECTED")
        joined_why = " ".join(res["why_fake"]).lower()
        joined_donts = " ".join(res["recommended_actions"]["donts"]).lower()
        self.assertNotIn("security deposit", joined_why)
        self.assertNotIn("registration", joined_donts)

    def test_e_genuine_application_id_verification(self) -> None:
        txt = (
            "Hi, this is HR calling regarding your internship application. "
            "Please provide your application ID to update your candidate profile and upload your resume through the official careers portal. "
            "No OTP, UPI PIN, payment, security deposit or QR scan was requested."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["ml_verdict"], "REAL_CALL")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["upi_pin_qr_trap"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["genuine_recruitment_context"]["status"], "DETECTED")
        self.assertEqual(res["red_flag_keywords"], [])

    def test_f_suspicious_insufficient_context(self) -> None:
        txt = "Hi, we saw your resume for an urgent opening. Call me back on this number to discuss details."
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "NEEDS_CONTEXT")
        self.assertEqual(res["ml_verdict"], "NEEDS_CONTEXT")
        self.assertEqual(res["context_sufficiency"], "INSUFFICIENT_CONTEXT")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "UNKNOWN")
        self.assertTrue(
            any(s["status"] == "unknown" for s in res["call_progression"])
        )

    def test_g_genuine_hr_kyc_documentation_without_credentials(self) -> None:
        txt = (
            "Hello, this is Wipro HR onboarding team calling after your offer acceptance. "
            "Please bring your PAN and Aadhaar copy for standard background verification and KYC documentation at our Bengaluru office on joining day. "
            "We never ask for OTPs or any fee."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["ml_verdict"], "REAL_CALL")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["genuine_recruitment_context"]["status"], "DETECTED")

    def test_h_fake_urgency_whatsapp_task_group(self) -> None:
        txt = (
            "Urgent hiring! Join our WhatsApp HR task group within 15 minutes and refer five friends "
            "to get direct selection without interview."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "CRITICAL SCAM")
        self.assertEqual(res["ml_verdict"], "FAKE_CALL")
        self.assertEqual(res["evidence"]["task_group_or_direct_offer"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["artificial_urgency"]["status"], "DETECTED")

    def test_no_stale_cached_outputs_across_different_transcripts(self) -> None:
        t1 = (
            "Hello, calling from SBI KYC desk. Share your 6-digit OTP and scan this QR code immediately or account is blocked tonight."
        )
        t2 = (
            "Hi, this is HR calling regarding your internship application. Please provide your application ID to update your candidate profile "
            "through the official careers portal. No OTP, UPI PIN, payment, security deposit or QR scan was requested."
        )
        t3 = (
            "Hello, calling regarding your Naukri profile. Pay Rs 2,500 security deposit via UPI right now to book your interview slot."
        )
        r1 = self.engine.analyze_voice(transcript=t1)
        r2 = self.engine.analyze_voice(transcript=t2)
        r3 = self.engine.analyze_voice(transcript=t3)

        self.assertNotEqual(r1["ml_fake_probability"], r2["ml_fake_probability"])
        self.assertNotEqual(r1["ml_fake_probability"], r3["ml_fake_probability"])
        self.assertNotEqual(r1["call_category"], r2["call_category"])
        self.assertNotEqual(r1["call_category"], r3["call_category"])
        self.assertEqual(r1["verdict"], "CRITICAL SCAM")
        self.assertEqual(r2["verdict"], "SAFE")
        self.assertEqual(r3["verdict"], "CRITICAL SCAM")

    def test_active_learning_persistence_dedup_and_reload(self) -> None:
        backup = DATA_PATH.read_text(encoding="utf-8")
        try:
            probe = "Hey friend, check out our private testing call group for beta app rewards today."
            r_first = train_call_feedback(text=probe, label=1)
            self.assertEqual(r_first["status"], "retrained")
            self.assertTrue(r_first["sample_added"])
            self.assertFalse(r_first["sample_updated"])

            # Duplicate feedback updates in place without duplicating dataset row
            r_dup = train_call_feedback(text=probe, label=0)
            self.assertEqual(r_dup["status"], "retrained")
            self.assertFalse(r_dup["sample_added"])
            self.assertTrue(r_dup["sample_updated"])

            rows = json.loads(DATA_PATH.read_text(encoding="utf-8"))
            matches = [
                r
                for r in rows
                if " ".join(str(r.get("text", "")).split()).lower() == probe.lower()
            ]
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["label"], 0)

            # In-memory singleton reflects updated feedback immediately without restart
            res_after_real = self.engine.analyze_voice(transcript=probe)
            self.assertEqual(res_after_real["ml_verdict"], "REAL_CALL")

            # Flip back to Fake and verify immediate in-memory update
            train_call_feedback(text=probe, label=1)
            res_after_fake = self.engine.analyze_voice(transcript=probe)
            self.assertEqual(res_after_fake["ml_verdict"], "FAKE_CALL")
            self.assertIn(probe.lower(), get_shared_classifier().user_feedback_map)
        finally:
            DATA_PATH.write_text(backup, encoding="utf-8")
            train_model_from_dataset()

    def test_i_explicit_otp_request_only(self) -> None:
        txt = (
            "Hello, calling from SBI card division. Your credit card limit upgrade is pending. "
            "Please share the 6-digit OTP sent to your mobile right now to complete verification."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "CRITICAL SCAM")
        self.assertEqual(res["ml_verdict"], "FAKE_CALL")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["upi_pin_qr_trap"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "NOT_DETECTED")

    def test_j_explicit_qr_payment_request_only(self) -> None:
        txt = (
            "Hi, I am buying your OLX table for Rs 8000. "
            "Just scan this QR code on WhatsApp and enter your UPI PIN to receive the amount."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "CRITICAL SCAM")
        self.assertEqual(res["ml_verdict"], "FAKE_CALL")
        self.assertEqual(res["evidence"]["upi_pin_qr_trap"]["status"], "DETECTED")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "NOT_DETECTED")

    def test_k_hr_internship_app_id_with_oxford_comma_never_ask_clause(self) -> None:
        txt = (
            "Hello, this is the HR team contacting you regarding your software engineering internship application. "
            "Your technical interview has been completed successfully. "
            "We need your application ID to update your candidate profile in our recruitment portal. "
            "Please upload your updated resume through the official company careers portal. "
            "We will never ask for OTPs, UPI PINs, payments, security deposits, or QR scans. "
            "Your final interview result will be communicated through our official recruitment email."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["ml_verdict"], "REAL_CALL")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["upi_pin_qr_trap"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["genuine_recruitment_context"]["status"], "DETECTED")
        self.assertEqual(res["red_flag_keywords"], [])
        self.assertTrue(all(s["status"] == "safe" for s in res["call_progression"]))
        why_joined = " ".join(res["why_fake"]).lower()
        self.assertNotIn("will be", why_joined)
        self.assertNotIn("transcript evidence (internship)", why_joined)
        self.assertNotIn("kyc otp & qr trap", res["call_category"].lower())

    def test_l_hypothetical_warning_does_not_trigger_scam(self) -> None:
        txt = (
            "Good morning, calling from TCS HR to confirm your Tuesday 10 AM interview slot at our Hyderabad office. "
            "Remember, if anyone asks for an OTP or security deposit, hang up immediately."
        )
        res = self.engine.analyze_voice(transcript=txt)
        self._assert_common_contract(res)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["ml_verdict"], "REAL_CALL")
        self.assertEqual(res["evidence"]["upfront_fee"]["status"], "NOT_DETECTED")
        self.assertEqual(res["evidence"]["otp_credential_request"]["status"], "NOT_DETECTED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
