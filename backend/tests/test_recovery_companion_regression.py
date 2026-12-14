"""Regression tests for KavachNet AI Recovery Companion (Feature #4)."""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from engines.incident_recovery_engine import IncidentRecoveryEngine
from engines.recovery_companion_engine import RecoveryCompanionEngine


class RecoveryCompanionRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.incident_engine = IncidentRecoveryEngine()
        cls.companion = RecoveryCompanionEngine()
        cls.upi_case = cls.incident_engine.investigate(
            scam_type="upi_bank_fraud",
            incident_datetime="2026-12-13 10:30 IST",
            amount_inr="18500",
            suspect_identifiers="refund.verify99@okaxis, +91 9849011223, UTR 434719820411",
            bank_or_platform="SBI / Google Pay",
            summary="Paid Rs 18,500 after deceptive UPI collect call.",
        )
        cls.job_case = cls.incident_engine.investigate(
            scam_type="fake_job_internship",
            incident_datetime="2026-12-13 09:00 IST",
            amount_inr="2499",
            suspect_identifiers="hr.talentclub@ybl, +91 7011489203, https://forms.gle/msftInternPay",
            bank_or_platform="WhatsApp / PhonePe",
            summary="Fake Microsoft-partner internship registration fee paid.",
        )

    def test_1_upi_fraud_victim_immediate_help_context_aware(self) -> None:
        res = self.companion.ask(
            question="My UPI account lost money. What should I do?",
            case_context=self.upi_case,
        )
        self.assertEqual(res["urgency_priority"], "IMMEDIATE")
        self.assertIn(self.upi_case["case_id"], res["answer"])
        self.assertIn("434719820411", res["answer"])
        self.assertIn("1930", res["answer"])
        self.assertIn("cybercrime.gov.in", res["answer"])
        self.assertTrue(res["verified_sources"])
        self.assertEqual(
            res["verified_sources"][0]["source_type"], "VERIFIED_OFFICIAL_SOURCE"
        )
        self.assertIn("guarantee financial recovery", res["safety_notice"].lower())
        self.assertIn("cannot freeze bank accounts", res["safety_notice"].lower())

    def test_2_fake_internship_payment_scam_guidance(self) -> None:
        res = self.companion.ask(
            question="How can I report a fake job offer?",
            case_context=self.job_case,
        )
        joined = (res["answer"] + " " + " ".join(res["action_steps"])).lower()
        self.assertIn("stop", joined)
        self.assertIn("official", joined)
        self.assertIn("cybercrime.gov.in", joined)
        self.assertIn("sancharsaathi.gov.in", joined)
        self.assertIn("1930", joined)
        self.assertTrue(res["verified_sources"])

    def test_3_what_is_utr_and_explain_extracted_utr(self) -> None:
        gen = self.companion.ask(question="What is a UTR number?")
        self.assertIn("Unique Transaction Reference", gen["answer"])
        self.assertTrue(any("npci" in s["organization"].lower() for s in gen["verified_sources"]))

        ctx_res = self.companion.ask(
            question="Explain the extracted UPI ID and UTR.",
            case_context=self.upi_case,
        )
        self.assertIn("434719820411", ctx_res["answer"])
        self.assertIn("refund.verify99@okaxis", ctx_res["answer"])

        # Missing UTR must never be invented
        no_utr_case = self.incident_engine.investigate(
            scam_type="upi_bank_fraud",
            summary="Money debited via UPI without copying reference yet.",
        )
        missing_res = self.companion.ask(
            question="Explain the extracted UPI ID and UTR.",
            case_context=no_utr_case,
        )
        self.assertIn("none extracted yet", missing_res["answer"].lower())
        self.assertTrue(missing_res["missing_case_info"])

    def test_4_already_contacted_1930_progress_aware(self) -> None:
        res = self.companion.ask(
            question="I already contacted 1930.",
            case_context=self.upi_case,
            completed_checklist_ids=[],
        )
        self.assertIn("chk-1930-call", res["suggested_completed_ids"])
        self.assertIn("acknowledgement", res["answer"].lower())
        self.assertIn("SBI / Google Pay", res["answer"])
        # Completed 1930 step must not be repeated as a pending action step
        self.assertFalse(
            any("Report Financial Fraud on Helpline 1930" in s for s in res["action_steps"])
        )
        self.assertEqual(res["context_used"]["completed_steps_count"], 1)

    def test_5_preserve_evidence_and_explain_complaint_draft(self) -> None:
        ev = self.incident_engine.hash_evidence(
            b"fake-upi-screenshot-bytes", "receipt.png", "image/png"
        )
        res_ev = self.companion.ask(
            question="How do I preserve evidence?",
            case_context=self.upi_case,
            evidence_hashes=[ev],
        )
        self.assertIn("1 SHA-256", res_ev["answer"])
        self.assertIn("uncropped", res_ev["answer"].lower())

        res_draft = self.companion.ask(
            question="Explain my complaint draft.",
            case_context=self.upi_case,
            evidence_hashes=[ev],
            complaint_draft=self.upi_case["complaint_draft"],
        )
        self.assertIn(self.upi_case["case_id"], res_draft["answer"])
        self.assertIn("edit", res_draft["answer"].lower())
        self.assertIn("review", res_draft["answer"].lower())

    def test_6_general_cyber_safety_question(self) -> None:
        res = self.companion.ask(
            question="How can I protect my accounts using strong passwords, 2FA, and avoid public Wi-Fi risks?"
        )
        self.assertFalse(res["information_unavailable"])
        self.assertEqual(res["urgency_priority"], "GUIDANCE")
        self.assertIn("2fa", (res["answer"] + " " + " ".join(res["action_steps"])).lower())
        self.assertTrue(res["general_guidance_notes"])

    def test_7_unavailable_verified_information_handled_honestly(self) -> None:
        res = self.companion.ask(
            question="What is the exact internal SLA and compensation cap in dollars under EU GDPR fine or FBI IC3 rule?"
        )
        self.assertTrue(res["information_unavailable"])
        self.assertEqual(res["verified_sources"], [])
        self.assertIn("unavailable", res["answer"].lower())

    def test_8_guaranteed_refund_safety_boundaries(self) -> None:
        res = self.companion.ask(
            question="Can you guarantee a 100% refund and freeze the scammer account?",
            case_context=self.upi_case,
        )
        ans_low = res["answer"].lower()
        self.assertIn("no platform", ans_low)
        self.assertIn("guarantee financial recovery", res["safety_notice"].lower())
        self.assertIn("cannot freeze bank accounts", res["safety_notice"].lower())
        self.assertIn("never share your otp", res["safety_notice"].lower())

    def test_9_whatsapp_threats_and_fastapi_route_registered(self) -> None:
        res_wa = self.companion.ask(
            question="Someone is threatening me through WhatsApp. How should I respond?"
        )
        ans_low = res_wa["answer"].lower()
        self.assertIn("do not engage", ans_low)
        self.assertIn("sancharsaathi.gov.in", ans_low)
        self.assertIn("cybercrime.gov.in", ans_low)

        main_src = (BACKEND_DIR / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(main_src)
        self.assertTrue(
            any(
                isinstance(n, ast.FunctionDef) and n.name == "ask_incident_companion"
                for n in ast.walk(tree)
            ),
            "/api/incident/companion handler missing from main.py",
        )
        self.assertTrue(
            any(
                isinstance(n, ast.FunctionDef) and n.name == "append_incident_demand"
                for n in ast.walk(tree)
            ),
            "/api/incident/append-demand handler missing from main.py",
        )

    def test_10_zero_evidence_hashes_draft_contradiction_fixed(self) -> None:
        draft = self.upi_case["complaint_draft"]
        self.assertIn(
            "No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission.",
            draft,
        )
        self.assertNotIn("am attaching SHA-256 verified digital evidence", draft)
        self.assertNotIn("evidence files listed in Section 4 are attached", draft)

    def test_11_evidence_hashes_present_in_complaint_draft(self) -> None:
        ev = self.incident_engine.hash_evidence(
            b"upi-transfer-proof-png", "upi_receipt.png", "image/png"
        )
        case_with_ev = self.incident_engine.investigate(
            scam_type="upi_bank_fraud",
            incident_datetime="2026-12-13 10:30 IST",
            amount_inr="18500",
            suspect_identifiers="refund.verify99@okaxis, UTR 434719820411",
            bank_or_platform="SBI / Google Pay",
            summary="Paid Rs 18,500 after deceptive UPI collect call.",
            evidence_hashes=[ev],
        )
        draft = case_with_ev["complaint_draft"]
        self.assertIn(ev["sha256"], draft)
        self.assertIn("upi_receipt.png", draft)
        self.assertIn("files listed in Section 4 are attached", draft)
        self.assertNotIn("No SHA-256 evidence hashes have been recorded yet", draft)

    def test_12_1930_non_guaranteed_lien_wording(self) -> None:
        expected_1930_sentence = (
            "Immediately report the financial cyber fraud through 1930. "
            "The acknowledgement and transaction details can help authorities and participating banks "
            "coordinate timely action to attempt to hold or freeze the disputed funds. "
            "Lien marking or recovery is not guaranteed."
        )
        # 1) Checklist & urgency & draft wording in IncidentRecoveryEngine
        chk_1930 = next(
            item for item in self.upi_case["checklist"] if item["id"] == "chk-1930-call"
        )
        self.assertIn(
            "authorities and participating banks coordinate timely action to attempt to hold or freeze the disputed funds",
            chk_1930["action"],
        )
        self.assertIn("Lien marking or recovery is not guaranteed.", chk_1930["action"])
        self.assertNotIn("to trigger NPCI/bank lien marking", chk_1930["action"])
        self.assertIn(
            "lien marking or recovery is not guaranteed",
            self.upi_case["complaint_draft"].lower(),
        )
        self.assertIn(
            "lien marking or recovery is not guaranteed",
            self.upi_case["urgency_note"].lower(),
        )

        # 2) Companion & RAG KB guidance
        comp_res = self.companion.ask(
            question="My UPI account lost money. What should I do?",
            case_context=self.upi_case,
        )
        self.assertIn(expected_1930_sentence, comp_res["answer"])
        kb_text = (BACKEND_DIR / "data" / "recovery_companion_kb.json").read_text(encoding="utf-8")
        self.assertIn(expected_1930_sentence, kb_text)

    def test_13_additional_kit_fee_demand_confirmed_append(self) -> None:
        comp_res = self.companion.ask(
            question="The scammer is demanding an additional ₹5,000 kit fee to kit.desk@ybl today.",
            case_context=self.job_case,
        )
        self.assertEqual(comp_res["urgency_priority"], "IMMEDIATE")
        self.assertIn(self.job_case["case_id"], comp_res["answer"])
        self.assertIn("stop all further payments", comp_res["answer"].lower())
        proposal = comp_res["pending_case_update"]
        self.assertIsNotNone(proposal)
        self.assertTrue(proposal["requires_confirmation"])
        self.assertEqual(proposal["additional_amount_inr"], 5000.0)
        self.assertIn("kit.desk@ybl", proposal["extracted_indicators"]["upi_ids"])

        orig_timeline = list(self.job_case["timeline"])
        updated_case = self.incident_engine.append_demand(
            existing_case=self.job_case,
            additional_amount_inr=proposal["additional_amount_inr"],
            demand_datetime=proposal["demand_datetime"],
            demand_note=proposal["demand_note"],
            additional_identifiers=proposal["additional_identifiers_text"],
            confirmed=True,
        )
        # Original timeline entries must remain verbatim, with a new entry appended
        self.assertEqual(updated_case["timeline"][: len(orig_timeline)], orig_timeline)
        self.assertEqual(len(updated_case["timeline"]), len(orig_timeline) + 1)
        self.assertIn("5,000.00", updated_case["timeline"][-1]["title"])
        self.assertIn("kit.desk@ybl", updated_case["indicators"]["upi_ids"])
        self.assertIn("hr.talentclub@ybl", updated_case["indicators"]["upi_ids"])
        self.assertIn(
            "No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission.",
            updated_case["complaint_draft"],
        )

    def test_14_declined_case_update_leaves_original_unchanged(self) -> None:
        comp_decline = self.companion.ask(
            question="Decline, keep the original case without updating.",
            case_context=self.job_case,
        )
        self.assertTrue(comp_decline["case_update_declined"])
        self.assertIn("unchanged", comp_decline["answer"].lower())

        untouched = self.incident_engine.append_demand(
            existing_case=self.job_case,
            additional_amount_inr=5000,
            demand_datetime="2026-12-13 15:00 IST",
            demand_note="Scammer demanded additional Rs 5,000 kit fee",
            confirmed=False,
        )
        self.assertEqual(untouched, self.job_case)


if __name__ == "__main__":
    unittest.main()
