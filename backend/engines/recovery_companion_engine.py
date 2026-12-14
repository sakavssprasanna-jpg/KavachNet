"""RAG-Backed, Context-Aware & Progress-Aware AI Recovery Companion (Feature #4)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engines.incident_recovery_engine import IncidentRecoveryEngine

KB_PATH = Path(__file__).resolve().parent.parent / "data" / "recovery_companion_kb.json"

SENSITIVE_CRED_MENTION_RE = re.compile(
    r"\b(?:otp|upi\s*pin|mpin|cvv|atm\s*pin|password)\b", re.IGNORECASE
)
GENERAL_HYGIENE_RE = re.compile(
    r"\b(?:public\s+wi-?fi|wi-?fi|strong\s+password|password\s+manager|two[- ]factor|2fa|mfa|antivirus|malware|browser\s+extension|social\s+media|cyber\s+safety|safe\s+browsing|how\s+to\s+stay\s+safe)\b",
    re.IGNORECASE,
)
OUT_OF_KB_QUERY_RE = re.compile(
    r"\b(?:internal\s+sla|exact\s+reimbursement\s+percentage|compensation\s+cap\s+in\s+dollars|fdic|sec\s+rule|fbi\s+ic3|europol|gdpr\s+fine|crypto\s+tax\s+loophole|secret\s+bank\s+code|unreleased\s+policy|guaranteed\s+court\s+verdict)\b",
    re.IGNORECASE,
)
ADDITIONAL_DEMAND_RE = re.compile(
    r"(?:\b(?:demanding|demanded|asking|asked|wants|wanting|extorting)\b.{0,50}\b(?:more|extra|additional|another|kit|registration|training|processing|clearance|deposit|verification|fee|money|amount|rs|inr)\b|\b(?:additional|extra|another)\b.{0,35}\b(?:demand|fee|payment|money|deposit|charge|transfer|rs|inr|kit|registration|processing)\b|(?:₹|rs\.?|inr)\s*\d[\d,]*(?:\.\d+)?\s*(?:more|extra|additional|kit|fee|deposit))",
    re.IGNORECASE,
)
DECLINE_CASE_UPDATE_RE = re.compile(
    r"\b(?:decline|don'?t\s+update|do\s+not\s+update|skip\s+updating|keep\s+(?:the\s+)?original|do\s+not\s+save|don'?t\s+save|no,?\s*(?:keep|skip|decline|cancel))\b",
    re.IGNORECASE,
)
DEMAND_AMOUNT_RE = re.compile(
    r"(?:₹|rs\.?|inr)\s*(\d[\d,]*(?:\.\d+)?)", re.IGNORECASE
)


class RecoveryCompanionEngine:
    """Grounded, safe conversational cyber-recovery companion with official-source RAG."""

    def __init__(self, kb_path: Path = KB_PATH) -> None:
        self.kb_path = kb_path
        self._kb_cache: Optional[Dict[str, Any]] = None
        self._vectorizer: Any = None
        self._doc_matrix: Any = None
        self._docs: List[Dict[str, Any]] = []
        self._load_kb()

    def _load_kb(self) -> None:
        if not self.kb_path.exists():
            self._kb_cache = {"documents": [], "source_updated_at": "2026-12-13"}
            self._docs = []
            return
        with self.kb_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        self._kb_cache = data
        self._docs = list(data.get("documents", []))
        if not self._docs:
            return
        try:
            from sklearn.feature_extraction.text import TfidfVectorizer  # type: ignore

            corpus = [
                " ".join(
                    [
                        str(d.get("title", "")),
                        " ".join(str(t) for t in d.get("topics", [])),
                        str(d.get("content", "")),
                        " ".join(str(s) for s in d.get("action_steps", [])),
                    ]
                )
                for d in self._docs
            ]
            self._vectorizer = TfidfVectorizer(
                ngram_range=(1, 2), stop_words="english"
            )
            self._doc_matrix = self._vectorizer.fit_transform(corpus)
        except Exception:
            self._vectorizer = None
            self._doc_matrix = None

    def retrieve_sources(
        self, query: str, scam_type: str = "", top_k: int = 3
    ) -> Tuple[List[Dict[str, Any]], float]:
        """Retrieves official KB documents via TF-IDF + topic overlap without inventing sources."""
        if not self._docs:
            return [], 0.0

        q_low = query.lower()
        q_tokens = set(re.findall(r"[a-z0-9]{2,}", q_low))
        sims: List[float] = [0.0] * len(self._docs)

        if self._vectorizer is not None and self._doc_matrix is not None:
            try:
                from sklearn.metrics.pairwise import cosine_similarity  # type: ignore

                q_vec = self._vectorizer.transform([query])
                vec_sims = cosine_similarity(q_vec, self._doc_matrix)[0]
                sims = [float(x) for x in vec_sims]
            except Exception:
                pass

        # Compute topic overlap separately from scam_type bias to detect truly out-of-KB queries
        raw_relevance: List[float] = []
        boosted_scores: List[float] = []

        scam_doc_map = {
            "upi_bank_fraud": {"i4c_1930_golden_hour", "npci_rbi_utr_dispute", "ncrp_cybercrime_portal"},
            "qr_payment_scam": {"i4c_1930_golden_hour", "npci_rbi_utr_dispute", "ncrp_cybercrime_portal"},
            "fake_job_internship": {"fake_job_internship_reporting", "sanchar_saathi_chakshu", "ncrp_cybercrime_portal"},
            "phishing_account_compromise": {"account_compromise_phishing_recovery", "ncrp_cybercrime_portal", "i4c_1930_golden_hour"},
            "impersonation_extortion": {"whatsapp_extortion_threats", "sanchar_saathi_chakshu", "ncrp_cybercrime_portal"},
        }
        preferred_ids = scam_doc_map.get(scam_type, set())

        for idx, doc in enumerate(self._docs):
            topics = [str(t).lower() for t in doc.get("topics", [])]
            topic_hits = sum(
                1
                for t in topics
                if t in q_low or bool(set(re.findall(r"[a-z0-9]{2,}", t)) & q_tokens)
            )
            rel = sims[idx] + (0.12 * min(3, topic_hits))
            raw_relevance.append(rel)
            boost = 0.08 if doc.get("id") in preferred_ids else 0.0
            boosted_scores.append(rel + boost)

        max_raw_rel = max(raw_relevance) if raw_relevance else 0.0
        ranked = sorted(
            enumerate(self._docs),
            key=lambda pair: boosted_scores[pair[0]],
            reverse=True,
        )

        selected: List[Dict[str, Any]] = []
        for idx, doc in ranked[:top_k]:
            if boosted_scores[idx] < 0.06 and max_raw_rel < 0.08:
                continue
            selected.append(
                {
                    "id": doc.get("id"),
                    "title": doc.get("title"),
                    "organization": doc.get("organization"),
                    "url": doc.get("url"),
                    "source_type": doc.get("source_type", "VERIFIED_OFFICIAL_SOURCE"),
                    "last_verified": doc.get("last_verified", "2026-12-13"),
                    "relevance_score": round(boosted_scores[idx], 4),
                    "excerpt": doc.get("content", ""),
                    "kb_steps": list(doc.get("action_steps", [])),
                }
            )
        return selected, round(max_raw_rel, 4)

    @staticmethod
    def _infer_completed_from_text(
        question_low: str,
        checklist: List[Dict[str, Any]],
        existing_completed_ids: List[str],
    ) -> Tuple[List[str], List[str]]:
        """Detects completed checklist items from UI state and natural-language declarations."""
        completed = list(dict.fromkeys(str(x) for x in existing_completed_ids if x))
        newly_suggested: List[str] = []

        markers = (
            ("chk-1930-call", ("already contacted 1930", "called 1930", "dialed 1930", "reported to 1930", "reported on 1930", "done 1930")),
            ("chk-bank-freeze", ("already contacted my bank", "called my bank", "informed the bank", "reported to bank", "dispute with bank", "froze my account", "blocked my upi")),
            ("chk-ncrp-portal", ("submitted my complaint", "filed my complaint", "filed on cybercrime", "submitted on ncrp", "got acknowledgement", "registered complaint")),
            ("chk-chakshu", ("reported on chakshu", "reported on sanchar saathi")),
            ("chk-sha256-proof", ("hashed my evidence", "saved sha-256", "preserved evidence")),
        )
        available_ids = {str(item.get("id")) for item in checklist}
        for chk_id, phrases in markers:
            if any(p in question_low for p in phrases):
                if chk_id not in completed:
                    if not available_ids or chk_id in available_ids:
                        completed.append(chk_id)
                        newly_suggested.append(chk_id)
        return completed, newly_suggested

    @staticmethod
    def _build_missing_case_info(case_ctx: Dict[str, Any], question_low: str) -> List[str]:
        """Identifies genuinely missing case fields without inventing them."""
        if not case_ctx:
            return []
        missing: List[str] = []
        ind = case_ctx.get("indicators") or {}
        if not ind.get("utrs") and any(
            k in question_low for k in ("utr", "bank", "1930", "lost", "money", "complaint", "draft", "refund")
        ):
            missing.append("12-digit UTR / RRN transaction reference ID (check your UPI app receipt or bank SMS).")
        if (
            not case_ctx.get("bank_or_platform")
            or case_ctx.get("bank_or_platform") == "Unspecified Bank / Platform"
        ):
            missing.append("Exact bank or payment app name (e.g., SBI, HDFC, PhonePe, Google Pay).")
        if not case_ctx.get("amount_inr") and case_ctx.get("scam_type") in ("upi_bank_fraud", "qr_payment_scam"):
            missing.append("Disputed transaction amount in INR (if money left your account).")
        return missing

    def ask(
        self,
        question: str,
        case_context: Optional[Dict[str, Any]] = None,
        completed_checklist_ids: Optional[List[str]] = None,
        evidence_hashes: Optional[List[Dict[str, Any]]] = None,
        complaint_draft: Optional[str] = None,
        chat_history: Optional[List[Dict[str, str]]] = None,
    ) -> Dict[str, Any]:
        clean_q = " ".join((question or "").split()).strip()
        if not clean_q:
            raise ValueError("Please enter a recovery question for the AI Recovery Companion.")
        q_low = clean_q.lower()

        ctx = dict(case_context or {})
        has_active_case = bool(ctx.get("case_id") or ctx.get("scam_type"))
        scam_type = str(ctx.get("scam_type") or "")
        scam_label = str(ctx.get("scam_type_label") or "General Cyber Safety")
        amount_inr = ctx.get("amount_inr")
        bank_or_platform = str(ctx.get("bank_or_platform") or "").strip()
        if bank_or_platform == "Unspecified Bank / Platform":
            bank_or_platform = ""
        indicators = dict(ctx.get("indicators") or {})
        utrs = list(indicators.get("utrs") or [])
        upi_ids = list(indicators.get("upi_ids") or [])
        phones = list(indicators.get("phones") or [])
        urls = list(indicators.get("urls") or [])
        checklist = list(ctx.get("checklist") or [])
        ev_hashes = list(evidence_hashes if evidence_hashes is not None else ctx.get("evidence_hashes") or [])

        # Progress tracking across checklist state + user conversational statements
        base_completed = list(completed_checklist_ids or [])
        if ctx.get("completed_checklist_ids"):
            base_completed.extend(str(x) for x in ctx["completed_checklist_ids"])
        completed_ids, suggested_completed_ids = self._infer_completed_from_text(
            q_low, checklist, base_completed
        )
        completed_set = set(completed_ids)
        completed_steps = [c for c in checklist if str(c.get("id")) in completed_set]
        pending_steps = [c for c in checklist if str(c.get("id")) not in completed_set]

        # Retrieve grounded official sources from local RAG KB
        sources, max_raw_rel = self.retrieve_sources(clean_q, scam_type=scam_type, top_k=3)

        # Safety checks (never guarantee refunds, never ask for OTP/PIN/passwords, never claim KavachNet freezes accounts)
        asks_guarantee = any(
            p in q_low
            for p in (
                "guarantee",
                "guaranteed",
                "definitely get",
                "100% refund",
                "100 percent",
                "will i get my money back",
                "can kavachnet freeze",
                "reverse the transaction",
                "can you reverse",
                "can you refund",
            )
        )
        user_mentions_cred = bool(SENSITIVE_CRED_MENTION_RE.search(q_low))

        safety_notice = (
            "Safety Boundary: KavachNet cannot freeze bank accounts, reverse UPI transfers, or guarantee financial recovery. Never share your OTP, UPI PIN, MPIN, CVV, or banking passwords with anyone (including support chats), and do not contact suspected scammers."
        )

        missing_case_info = self._build_missing_case_info(ctx, q_low)
        general_guidance_notes: List[str] = []
        action_steps: List[str] = []
        information_unavailable = False
        urgency_priority = "GUIDANCE"
        pending_case_update: Optional[Dict[str, Any]] = None
        case_update_declined = False

        is_additional_demand = bool(ADDITIONAL_DEMAND_RE.search(clean_q))
        is_decline_update = bool(DECLINE_CASE_UPDATE_RE.search(q_low)) and (
            has_active_case or any("confirm" in str(m.get("content", "")).lower() or "append" in str(m.get("content", "")).lower() for m in (chat_history or []))
        )
        is_general_hygiene = bool(GENERAL_HYGIENE_RE.search(q_low)) and not has_active_case
        is_out_of_kb = bool(OUT_OF_KB_QUERY_RE.search(q_low)) or (
            max_raw_rel < 0.08
            and not has_active_case
            and not asks_guarantee
            and not is_general_hygiene
            and not is_additional_demand
            and not is_decline_update
        )

        non_guaranteed_1930 = (
            "Immediately report the financial cyber fraud through 1930. "
            "The acknowledgement and transaction details can help authorities and participating banks coordinate timely action to attempt to hold or freeze the disputed funds. "
            "Lien marking or recovery is not guaranteed."
        )

        # Route 0A: User explicitly declines appending a proposed case update
        if is_decline_update:
            urgency_priority = "GUIDANCE"
            case_ref = f"case {ctx.get('case_id')}" if ctx.get("case_id") else "your existing case"
            answer = (
                f"Understood — no changes were saved. {case_ref.capitalize()} remains completely unchanged with your original timeline, amount, and indicators intact."
            )
            action_steps = [
                "Continue following your existing containment checklist and do not send any additional money to the scammer.",
                "If you change your mind later, paste the new demand details and confirm before updating your case.",
            ]
            case_update_declined = True

        # Route 0B: Additional scammer money/fee demand related to active case
        elif is_additional_demand:
            urgency_priority = "IMMEDIATE"
            amt_match = DEMAND_AMOUNT_RE.search(clean_q)
            extracted_add_amt: Optional[float] = None
            if amt_match:
                try:
                    extracted_add_amt = float(amt_match.group(1).replace(",", ""))
                except ValueError:
                    extracted_add_amt = None
            extracted_new_iocs = IncidentRecoveryEngine._extract_iocs(clean_q)
            demand_dt = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            amt_desc = f" of Rs {extracted_add_amt:,.2f}" if extracted_add_amt else ""

            if has_active_case:
                case_id_str = str(ctx.get("case_id") or "your active case")
                answer = (
                    f"This appears to be a continuation of your existing incident ({case_id_str}) — scammers frequently escalate with follow-up demands{amt_desc} "
                    "(such as kit fees, processing fees, taxes, or release charges). STOP all further payments immediately and do not transfer any additional money. "
                    "Would you like me to append this new demand (amount, date, note, and any new identifiers) to "
                    f"{case_id_str} without overwriting your original timeline or incident details? Nothing has been modified yet — please confirm below before saving."
                )
                pending_case_update = {
                    "requires_confirmation": True,
                    "target_case_id": case_id_str,
                    "additional_amount_inr": extracted_add_amt,
                    "demand_datetime": demand_dt,
                    "demand_note": clean_q,
                    "additional_identifiers_text": clean_q,
                    "extracted_indicators": extracted_new_iocs,
                    "proposed_timeline_entry": {
                        "stage": "FOLLOW-UP DEMAND",
                        "time_label": demand_dt,
                        "title": (
                            f"Additional Scammer Demand Logged (Rs {extracted_add_amt:,.2f})"
                            if extracted_add_amt
                            else "Additional Scammer Demand Logged"
                        ),
                        "detail": f"{clean_q} — Stop all further payments immediately.",
                    },
                }
            else:
                answer = (
                    f"Follow-up demands{amt_desc} (such as kit fees, release charges, or processing fees) are a classic continuation tactic. "
                    "STOP all further payments immediately. Fill out Section 1 (Incident Intake Form) first to create a Case ID, or preserve screenshots/messages of this new demand before reporting."
                )

            action_steps = [
                "STOP further payments immediately — never pay additional kit, clearance, tax, or verification fees.",
                non_guaranteed_1930,
                "Save uncropped screenshots and identifiers from this new demand (Section 4 SHA-256) and update your NCRP / bank report if needed.",
            ]

        # Route 1: Refund guarantee / account-freeze capability boundary
        elif asks_guarantee:
            urgency_priority = "HIGH" if has_active_case and amount_inr else "GUIDANCE"
            answer = (
                "No platform — including KavachNet — can guarantee a refund, reverse a completed UPI transfer directly, or automatically freeze a bank account. "
                + non_guaranteed_1930
            )
            if has_active_case:
                amt_note = f" for Rs {float(amount_inr):,.2f}" if amount_inr else ""
                next_p = pending_steps[0]["title"] if pending_steps else "Follow up on cybercrime.gov.in and with your bank fraud desk"
                answer += (
                    f" For your active case {ctx.get('case_id')}{amt_note}, your strongest step right now is: {next_p}."
                )
            for ps in pending_steps[:3]:
                action_steps.append(f"{ps['title']}: {ps['action']}")
            if not action_steps:
                action_steps = [
                    non_guaranteed_1930,
                    "Raise a fraud dispute with your bank through its verified official app, branch, or helpline.",
                    "Submit and track your formal complaint at https://cybercrime.gov.in.",
                ]
            general_guidance_notes.append(
                "Avoid any person, social media agent, or caller claiming they can 'recover' or 'unlock' stolen funds for an upfront fee — those are recovery scams."
            )

        # Route 2: Unavailable verified KB policy / out-of-scope factual query
        elif is_out_of_kb:
            information_unavailable = True
            sources = []
            answer = (
                "Verified official source information for this specific question or policy is unavailable in KavachNet's local knowledge base. "
                "To avoid fabricating policies, timelines, or helpline details, verify this directly with your official bank branch, RBI Ombudsman (cms.rbi.org.in), or the official portal at https://cybercrime.gov.in."
            )
            general_guidance_notes.append(
                "General safety practice (not a policy guarantee): never act on unverified third-party claims, never pay upfront recovery fees, and keep original transaction receipts intact."
            )
            action_steps = [
                "Consult official documentation directly on https://cybercrime.gov.in, https://www.rbi.org.in, or your bank's verified website.",
                "If this question relates to an active fraud loss, prioritize reporting on 1930 and your bank's official fraud desk.",
            ]

        # Route 3: "What is UTR" / "Explain extracted UPI ID and UTR"
        elif any(k in q_low for k in ("utr", "rrn", "reference number", "reference id")):
            urgency_priority = "HIGH" if has_active_case and amount_inr else "GUIDANCE"
            utr_explain = (
                "A UTR (Unique Transaction Reference, also called RRN / UPI Reference ID) is a unique settlement code (typically 12 digits for UPI/IMPS) generated by banks to trace money from your account to the beneficiary account."
            )
            if has_active_case:
                utr_str = ", ".join(utrs) if utrs else "none extracted yet from your intake summary"
                upi_str = ", ".join(upi_ids) if upi_ids else "none extracted yet"
                answer = (
                    f"{utr_explain} In your active case ({ctx.get('case_id')}), extracted UTR(s): {utr_str}; "
                    f"extracted suspect UPI ID(s): {upi_str}. Banks and Helpline 1930 use this exact UTR to identify the receiving bank account."
                )
            else:
                answer = f"{utr_explain} You can find it in your UPI app transaction details or bank SMS alert, and should provide it immediately when calling 1930 or contacting your bank."
            action_steps = [
                "Locate the 12-digit UTR/UPI Ref ID inside your payment app receipt or bank SMS.",
                "Include the exact UTR in your 1930 report, bank fraud dispute, and cybercrime.gov.in filing.",
            ]
            if not utrs and has_active_case:
                action_steps.append(
                    "Paste the UTR into your Section 1 Intake Form and re-run investigation so it embeds into your complaint draft."
                )

        # Route 4: Already contacted 1930 or submitted complaint / check status
        elif any(
            k in q_low
            for k in (
                "already contacted 1930",
                "called 1930",
                "contacted 1930",
                "submitted my complaint",
                "complaint status",
                "track complaint",
                "what should i do next",
                "what next",
            )
        ):
            urgency_priority = "HIGH" if pending_steps else "GUIDANCE"
            done_1930 = "chk-1930-call" in completed_set
            done_bank = "chk-bank-freeze" in completed_set
            done_ncrp = "chk-ncrp-portal" in completed_set or "submitted my complaint" in q_low

            parts: List[str] = []
            if done_1930:
                parts.append(
                    "Good — keep your 1930 acknowledgement/reference details safely."
                )
            if done_ncrp:
                parts.append(
                    "To check complaint status, open https://cybercrime.gov.in and use the 'Track your Complaint' / Check Status option with your acknowledgement number."
                )
            if not done_bank:
                bank_hint = bank_or_platform or "your bank"
                utr_hint = f" (quoting UTR {', '.join(utrs)})" if utrs else ""
                parts.append(
                    f"Have you also reported the disputed transaction to {bank_hint} through its verified official fraud desk{utr_hint}?"
                )
            if pending_steps:
                next_titles = [
                    ps["title"]
                    for ps in pending_steps
                    if ps.get("id") not in (("chk-ncrp-portal",) if done_ncrp else ())
                ][:3]
                if next_titles:
                    parts.append(
                        "Your remaining pending steps in this case are: " + "; ".join(next_titles) + "."
                    )
            if not parts:
                parts.append(
                    "Good progress. Keep your 1930 and NCRP acknowledgement numbers safe, respond only to verified bank/police correspondence, and track status on https://cybercrime.gov.in."
                )
            answer = " ".join(parts)

            for ps in pending_steps:
                if done_ncrp and ps.get("id") == "chk-ncrp-portal":
                    continue
                action_steps.append(f"{ps['title']}: {ps['action']}")
            if not action_steps:
                action_steps = [
                    "Keep your 1930 / NCRP acknowledgement number handy and check status on https://cybercrime.gov.in.",
                    "Share your acknowledgement reference with your bank's official fraud grievance officer if you have not already done so.",
                    "Ensure all uncropped receipts and chat screenshots are hashed in Section 4 (SHA-256) and stored safely.",
                ]

        # Route 5: Complaint draft explanation / bank complaint prep / organize & preserve evidence
        elif any(
            k in q_low
            for k in (
                "complaint draft",
                "explain my complaint",
                "bank complaint",
                "prepare information",
                "preserve evidence",
                "organize my evidence",
                "what documents",
                "evidence",
            )
        ):
            wants_draft = any(k in q_low for k in ("draft", "bank complaint", "prepare information"))
            if wants_draft and has_active_case:
                amt_disp = f"Rs {float(amount_inr):,.2f}" if amount_inr else "No monetary loss entered"
                answer = (
                    f"Your draft for case {ctx.get('case_id')} ({scam_label}) summarizes: {amt_disp} on "
                    f"{bank_or_platform or 'your specified platform'}, {len(upi_ids)} UPI ID(s), {len(utrs)} UTR(s), "
                    f"{len(phones)} phone number(s), {len(urls)} URL(s), and {len(ev_hashes)} SHA-256 evidence digest(s). "
                    "You can edit every line directly in Section 5 and review accuracy carefully before submitting to your bank or cybercrime.gov.in."
                )
                action_steps = [
                    "Review and edit Section 5 (Complaint Draft) so dates, UTRs, and amounts match your bank statement exactly.",
                    "Attach uncropped payment receipts and chat logs in Section 4 so their SHA-256 hashes sync into Section 4 of the draft.",
                    "Submit the verified details at https://cybercrime.gov.in and via your bank's official fraud dispute channel.",
                ]
            elif wants_draft and not has_active_case:
                answer = (
                    "No active incident case has been analyzed yet. Fill out Section 1 (Incident Intake Form) with your scam category, bank/app, date/time, and identifiers, then click Investigate Incident to generate an editable draft you can review."
                )
                action_steps = [
                    "Complete Section 1 (Incident Intake Form) and click Investigate Incident.",
                    "Review and customize the generated draft in Section 5 before copying or downloading it.",
                ]
            else:
                hashed_msg = (
                    f"You currently have {len(ev_hashes)} SHA-256 verified item(s) logged in Section 4."
                    if ev_hashes
                    else "You have 0 items hashed in Section 4 so far."
                )
                answer = (
                    f"To preserve cybercrime evidence properly, save original uncropped screenshots (showing full timestamps, numbers, UPI IDs, and URLs), official bank/UPI PDF receipts with UTR/RRN, and original email headers without editing or re-compressing them. {hashed_msg}"
                )
                action_steps = [
                    "Keep original uncropped screenshots of chats, SMS alerts, QR posters, and payment receipts.",
                    "Download official PDF bank/UPI statements showing the 12-digit UTR/RRN.",
                    "Upload files or paste logs in Section 4 to compute SHA-256 integrity hashes before filing on https://cybercrime.gov.in.",
                ]

        # Route 6: Urgent UPI / Financial loss, Fake Job, WhatsApp Threat, Phishing, or General Safety
        else:
            if is_general_hygiene and not any(
                k in q_low for k in ("hacked", "compromise", "anydesk", "teamviewer", "lost money", "debited")
            ):
                urgency_priority = "GUIDANCE"
                answer = (
                    "For everyday cyber safety hygiene: use unique strong passwords (stored in a reputable password manager), enable hardware/app-based two-factor authentication (2FA), keep your OS and browser updated, avoid netbanking over unencrypted public Wi-Fi, and verify URLs before entering logins."
                )
                action_steps = [
                    "Use unique passphrases for banking, UPI-linked email, and social accounts.",
                    "Enable app/SMS 2FA on email, WhatsApp (Two-Step Verification PIN), and financial portals.",
                    "If you ever encounter a suspicious link or call in India, verify it first and report scams on https://sancharsaathi.gov.in or 1930 / https://cybercrime.gov.in.",
                ]
                general_guidance_notes.append(
                    "Distinguished note: the hygiene tips above are general security guidance; official Indian cyber reporting links are listed in Verified Sources."
                )
            else:
                is_financial = scam_type in ("upi_bank_fraud", "qr_payment_scam") or any(
                    k in q_low for k in ("upi", "lost money", "debited", "bank", "1930", "fraud")
                )
                is_whatsapp_threat = scam_type == "impersonation_extortion" or any(
                    k in q_low for k in ("threat", "threatening", "whatsapp", "blackmail", "extort", "digital arrest")
                )
                is_fake_job = scam_type == "fake_job_internship" or any(
                    k in q_low for k in ("job", "internship", "offer", "recruiter")
                )
                is_phishing = scam_type == "phishing_account_compromise" or any(
                    k in q_low for k in ("phish", "hacked", "compromise", "anydesk", "teamviewer", "password", "account")
                )

                if is_financial:
                    urgency_priority = "IMMEDIATE"
                    ctx_prefix = ""
                    if has_active_case:
                        amt_txt = f" of Rs {float(amount_inr):,.2f}" if amount_inr else ""
                        utr_txt = f" (UTR: {', '.join(utrs)})" if utrs else ""
                        ctx_prefix = f"For your active {scam_label} case {ctx.get('case_id')}{amt_txt}{utr_txt}: "
                    if "chk-1930-call" in completed_set:
                        answer = (
                            f"{ctx_prefix}Since 1930 is already marked done, immediately contact "
                            f"{bank_or_platform or 'your bank'} through its verified official channel to raise a fraud dispute and complete any remaining pending checklist steps."
                        )
                    else:
                        answer = (
                            f"{ctx_prefix}{non_guaranteed_1930} Also report the unauthorized/deceptive transaction to "
                            f"{bank_or_platform or 'your bank'} through its verified official fraud helpline and file a formal complaint at https://cybercrime.gov.in."
                        )
                    for ps in pending_steps:
                        action_steps.append(f"{ps['title']}: {ps['action']}")
                    if not action_steps:
                        action_steps = [
                            non_guaranteed_1930,
                            f"Contact {bank_or_platform or 'your bank'} through its official app/helpline to dispute the transaction and request account protection.",
                            "Submit a complaint on https://cybercrime.gov.in and preserve uncropped receipts/screenshots.",
                        ]
                elif is_whatsapp_threat:
                    urgency_priority = "IMMEDIATE" if amount_inr else "HIGH"
                    answer = (
                        "Do NOT engage with, negotiate with, or send money to anyone threatening you on WhatsApp or claiming a 'Digital Arrest'. "
                        "Stop replying immediately, preserve uncropped chat/number screenshots, block and report the contact in WhatsApp, report the number on Chakshu (https://sancharsaathi.gov.in), and file on https://cybercrime.gov.in (dial 1930 too if any money was transferred)."
                    )
                    action_steps = [
                        "Stop responding to the suspected scammer immediately and do not stay on coercive calls.",
                        "Take uncropped screenshots showing full phone numbers, messages, links, or payment demands and hash them in Section 4.",
                        "Block/report on WhatsApp, submit the number on https://sancharsaathi.gov.in, and file at https://cybercrime.gov.in.",
                    ]
                elif is_fake_job:
                    urgency_priority = "HIGH" if amount_inr else "GUIDANCE"
                    answer = (
                        "Stop sending any further registration, training, or kit fees immediately. Verify the recruiter exclusively through the company's official career portal, preserve all offer emails/chats/UPI receipts, report the contact on Chakshu (https://sancharsaathi.gov.in), and report any monetary loss on 1930 and https://cybercrime.gov.in."
                    )
                    action_steps = [
                        "Halt all further fee/deposit transfers and do not recruit friends into WhatsApp/Telegram job groups.",
                        "Verify openings independently on the company's official careers site or your campus placement cell.",
                        "Preserve offer letters, chat screenshots, UPI IDs, and UTRs; report at https://cybercrime.gov.in (plus 1930 if money was paid) and https://sancharsaathi.gov.in.",
                    ]
                elif is_phishing:
                    urgency_priority = "IMMEDIATE"
                    answer = (
                        "Secure your compromised device and accounts immediately: uninstall any remote screen-sharing app (AnyDesk/TeamViewer) or unknown APK, change email/banking passwords from a separate clean trusted device, revoke unknown active sessions, enable 2FA/MFA, and notify your bank/platform through verified official support channels."
                    )
                    action_steps = [
                        "Remove remote-control apps or suspicious APKs from the affected device (disconnect internet briefly if needed).",
                        "Reset banking, UPI, and primary email passwords from another clean trusted device and revoke all active sessions.",
                        "Enable MFA/2FA and contact your bank/service provider via verified official channels; report on 1930 / https://cybercrime.gov.in if financial loss occurred.",
                    ]
                else:
                    # General cyber safety question grounded in retrieved KB + safety principles
                    top_src = sources[0] if sources else None
                    if top_src:
                        answer = (
                            f"Based on {top_src['organization']} guidance: {top_src['excerpt']}"
                        )
                        action_steps = list(top_src.get("kb_steps", [])[:4])
                    else:
                        answer = (
                            "Follow core digital hygiene: verify senders and URLs independently before clicking or paying, never share OTPs/UPI PINs/passwords, keep multi-factor authentication enabled, and report suspicious Indian scam calls/SMS at https://sancharsaathi.gov.in or cybercrime losses at 1930 / https://cybercrime.gov.in."
                        )
                        action_steps = [
                            "Verify links and caller claims directly via official apps or portals.",
                            "Never enter your UPI PIN or share an OTP to receive money or refunds.",
                            "Report suspicious scam communications on https://sancharsaathi.gov.in and financial fraud on 1930 / https://cybercrime.gov.in.",
                        ]
                    general_guidance_notes.append(
                        "General cyber hygiene guidance is provided alongside official Indian reporting portals."
                    )

        if user_mentions_cred:
            general_guidance_notes.append(
                "Important reminder: never paste or share actual OTPs, UPI PINs, MPINs, CVVs, or passwords here or with anyone claiming to help recover funds."
            )

        # Build context-aware suggested questions without repeating completed items
        suggested_questions: List[str] = []
        if has_active_case:
            if "chk-1930-call" not in completed_set:
                suggested_questions.append("My UPI account lost money. What should I do?")
            else:
                suggested_questions.append("I already contacted 1930. What should I do next?")
            if utrs:
                suggested_questions.append("Explain the extracted UPI ID and UTR.")
            else:
                suggested_questions.append("What is a UTR number?")
            suggested_questions.append("Explain my complaint draft.")
            suggested_questions.append("How do I preserve evidence?")
        else:
            suggested_questions = [
                "My UPI account lost money. What should I do?",
                "How do I report a fake job offer?",
                "What is a UTR number?",
                "Someone is threatening me through WhatsApp. How should I respond?",
                "How do I preserve evidence?",
            ]

        return {
            "answer": answer,
            "urgency_priority": urgency_priority,
            "action_steps": action_steps[:5],
            "context_used": {
                "has_active_case": has_active_case,
                "case_id": ctx.get("case_id"),
                "scam_type": scam_type or None,
                "scam_type_label": scam_label if has_active_case else None,
                "completed_steps_count": len(completed_steps),
                "pending_steps_count": len(pending_steps),
                "completed_steps": [
                    {"id": s.get("id"), "title": s.get("title")} for s in completed_steps
                ],
                "pending_steps": [
                    {"id": s.get("id"), "title": s.get("title")} for s in pending_steps
                ],
            },
            "verified_sources": sources,
            "general_guidance_notes": list(dict.fromkeys(general_guidance_notes)),
            "information_unavailable": information_unavailable,
            "missing_case_info": missing_case_info,
            "suggested_questions": suggested_questions[:5],
            "suggested_completed_ids": suggested_completed_ids,
            "pending_case_update": pending_case_update,
            "case_update_declined": case_update_declined,
            "safety_notice": safety_notice,
        }
