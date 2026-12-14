"""Incident Investigation, Containment Checklist & SHA-256 Evidence Hasher (Feature #4)."""

from __future__ import annotations

import copy
import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

URL_REGEX = re.compile(
    r"(?:https?://[^\s<>'\"]+|(?:[a-zA-Z0-9-]+\.)+(?:com|in|org|net|jobs|top|xyz|click|tk|gq|zip|club|co|gov|sbi|gle|dev)(?:/[^\s<>'\"]*)?)",
    re.IGNORECASE,
)
EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
UPI_REGEX = re.compile(
    r"\b[a-zA-Z0-9._-]+@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|paytm|ibl|axl|upi|icici|sbi|hdfcbank|axisbank|airtel|payzapp|fbl|indus|federal|kotak)\b",
    re.IGNORECASE,
)
PHONE_REGEX = re.compile(r"(?:\+91[\s-]?)?[6-9]\d{9}\b")
UTR_NUMERIC_REGEX = re.compile(r"\b\d{12}\b")
UTR_PREFIXED_REGEX = re.compile(
    r"\b(?:UTR|RRN|TXN|REF(?:ERENCE)?(?:\s*NO\.?)?|UPI\s*REF)[:\s#-]*([A-Z0-9]{8,22})\b",
    re.IGNORECASE,
)
HANDLE_REGEX = re.compile(r"(?<![a-zA-Z0-9._-])@[a-zA-Z0-9_.]{3,32}\b")

SCAM_TYPE_LABELS: Dict[str, str] = {
    "upi_bank_fraud": "UPI / Bank Account Fraud",
    "fake_job_internship": "Fake Job / Internship Fee Scam",
    "phishing_account_compromise": "Phishing & Account Compromise",
    "impersonation_extortion": "Authority Impersonation / Digital Arrest Extortion",
    "qr_payment_scam": "QR Code Payment / Collect Trap",
}


class IncidentRecoveryEngine:
    """Fast, deterministic cybercrime incident triage, IOC extraction, and 1930 draft builder."""

    @staticmethod
    def _parse_amount(raw: Any) -> Optional[float]:
        if raw is None:
            return None
        if isinstance(raw, (int, float)):
            val = float(raw)
            return round(val, 2) if val > 0 else None
        cleaned = re.sub(
            r"[,₹\s]|\brs\.?\b|\binr\b", "", str(raw), flags=re.IGNORECASE
        ).strip()
        if not cleaned:
            return None
        try:
            val = float(cleaned)
            return round(val, 2) if val > 0 else None
        except ValueError:
            return None

    @staticmethod
    def _extract_iocs(text: str) -> Dict[str, List[str]]:
        emails = list(dict.fromkeys(EMAIL_REGEX.findall(text)))
        email_lower = {e.lower() for e in emails}
        email_domains = {e.split("@", 1)[1].lower() for e in emails if "@" in e}

        # Exclude bare email domains (e.g. gmail.com from scamhr@gmail.com) unless explicitly prefixed with http(s)://
        urls = [
            u
            for u in dict.fromkeys(u.rstrip(".,;:!?)") for u in URL_REGEX.findall(text))
            if "://" in u or u.lower() not in email_domains
        ]

        upi_ids = [
            u
            for u in dict.fromkeys(UPI_REGEX.findall(text))
            if u.lower() not in email_lower
        ]
        upi_lower = {u.lower() for u in upi_ids}

        raw_phones = PHONE_REGEX.findall(text)
        phones: List[str] = []
        seen_digits = set()
        for p in raw_phones:
            digits = re.sub(r"\D", "", p)[-10:]
            if len(digits) == 10 and digits not in seen_digits:
                seen_digits.add(digits)
                phones.append(f"+91 {digits}")

        utrs: List[str] = []
        for m in UTR_PREFIXED_REGEX.findall(text):
            val = m.strip().upper()
            if val and val not in utrs and val not in seen_digits:
                utrs.append(val)
        for m in UTR_NUMERIC_REGEX.findall(text):
            if m not in utrs and m[-10:] not in seen_digits:
                utrs.append(m)

        handles: List[str] = []
        for h in HANDLE_REGEX.findall(text):
            low = h.lower()
            if any(low in e for e in email_lower) or any(low in u for u in upi_lower):
                continue
            if h not in handles:
                handles.append(h)

        return {
            "urls": urls,
            "upi_ids": upi_ids,
            "phones": phones,
            "emails": emails,
            "utrs": utrs,
            "handles": handles,
        }

    @staticmethod
    def _determine_urgency(
        scam_type: str, amount_val: Optional[float], combined_lower: str
    ) -> Tuple[str, str]:
        has_remote_app = any(
            k in combined_lower
            for k in ("anydesk", "teamviewer", "quicksupport", "rustdesk", "screen share")
        )
        has_cred_loss = any(
            k in combined_lower
            for k in ("otp", "upi pin", "mpin", "password", "cvv", "logged in", "hacked")
        )

        if (
            (amount_val is not None and amount_val >= 5000)
            or has_remote_app
            or (scam_type in {"upi_bank_fraud", "impersonation_extortion", "qr_payment_scam"} and amount_val)
        ):
            return (
                "CRITICAL",
                "Golden-Hour emergency (< 2 hours): immediately report the financial cyber fraud through 1930 and contact your bank/UPI app via verified official channels. Lien marking or recovery is not guaranteed.",
            )
        if amount_val is not None or has_cred_loss or scam_type == "phishing_account_compromise":
            return (
                "HIGH",
                "High urgency: secure compromised bank/account access through verified official channels, revoke sessions, and file on cybercrime.gov.in + 1930 (lien marking or recovery is not guaranteed).",
            )
        return (
            "ELEVATED",
            "Containment advisory: preserve evidence hashes, block suspect handles/numbers on Chakshu, and monitor bank SMS alerts.",
        )

    @staticmethod
    def _build_checklist(
        scam_type: str,
        amount_val: Optional[float],
        bank_or_platform: str,
        combined_lower: str,
    ) -> List[Dict[str, str]]:
        bank_label = bank_or_platform or "your bank / UPI app"
        items: List[Dict[str, str]] = []

        if amount_val or scam_type in {"upi_bank_fraud", "qr_payment_scam"}:
            amt_note = f" (Rs {amount_val:,.2f})" if amount_val else ""
            items.append(
                {
                    "id": "chk-1930-call",
                    "priority": "IMMEDIATE",
                    "category": "1930 Golden Hour",
                    "title": "Report Financial Fraud on Helpline 1930",
                    "action": (
                        f"Immediately report the financial cyber fraud{amt_note} through 1930 with your UTR/RRN reference and beneficiary details. "
                        "The acknowledgement and transaction details can help authorities and participating banks coordinate timely action to attempt to hold or freeze the disputed funds. Lien marking or recovery is not guaranteed."
                    ),
                }
            )
            items.append(
                {
                    "id": "chk-bank-freeze",
                    "priority": "IMMEDIATE",
                    "category": "Bank / UPI Dispute",
                    "title": f"Raise Fraud Dispute & Request Account Protection on {bank_label}",
                    "action": f"Call {bank_label}'s official 24x7 fraud helpline, report unauthorized/deceptive debit with your 1930 acknowledgement, temporarily disable compromised UPI/netbanking access, and note the bank complaint SR number.",
                }
            )

        if scam_type == "phishing_account_compromise" or any(
            k in combined_lower for k in ("otp", "password", "login", "anydesk", "teamviewer")
        ):
            items.append(
                {
                    "id": "chk-revoke-access",
                    "priority": "IMMEDIATE",
                    "category": "Account & Device Lock",
                    "title": "Uninstall Remote Apps & Reset Passwords/MPIN",
                    "action": "Turn off mobile data/Wi-Fi briefly if AnyDesk/TeamViewer was installed, uninstall it, revoke active sessions, and change banking/UPI/email passwords from a clean device.",
                }
            )

        if scam_type == "impersonation_extortion":
            items.append(
                {
                    "id": "chk-break-isolation",
                    "priority": "IMMEDIATE",
                    "category": "Safety & Isolation Break",
                    "title": "Disconnect Video Call & Inform Trusted Family",
                    "action": "Hang up immediately — CBI, Police, TRAI, RBI, and Customs never conduct video-call 'Digital Arrests' or demand escrow transfers. Contact a family guardian right away.",
                }
            )

        if scam_type == "fake_job_internship":
            items.append(
                {
                    "id": "chk-halt-fees",
                    "priority": "HIGH",
                    "category": "Employment Verification",
                    "title": "Stop All Fee Transfers & Alert Campus Placement Cell",
                    "action": "Do not pay registration, kit, laptop, or certificate fees. Warn batchmates if a WhatsApp/Telegram group is circulating the fake drive.",
                }
            )

        items.extend(
            [
                {
                    "id": "chk-ncrp-portal",
                    "priority": "HIGH",
                    "category": "Official Filing",
                    "title": "Submit Formal Complaint on cybercrime.gov.in (NCRP)",
                    "action": "Upload transaction screenshots, chat logs, suspect UPI VPAs/URLs, and the complaint draft below on the National Cybercrime Reporting Portal.",
                },
                {
                    "id": "chk-chakshu",
                    "priority": "HIGH",
                    "category": "Telecom Blocking",
                    "title": "Report Scammer Numbers & SMS on Chakshu (Sanchar Saathi)",
                    "action": "Submit the caller's phone number, WhatsApp account, or SMS header at sancharsaathi.gov.in/sfc so DoT can block the fraud line.",
                },
                {
                    "id": "chk-sha256-proof",
                    "priority": "MEDIUM",
                    "category": "Evidence Preservation",
                    "title": "Hash Screenshots, Bank SMS & Chat Exports Below",
                    "action": "Generate SHA-256 hashes for all original screenshots, PDFs, and chat logs without cropping or editing metadata.",
                },
            ]
        )
        return items

    def _build_complaint_draft(
        self,
        *,
        case_id: str,
        type_label: str,
        clean_victim: str,
        clean_platform: str,
        clean_dt: str,
        amount_val: Optional[float],
        urgency_level: str,
        clean_summary: str,
        iocs: Dict[str, List[str]],
        checklist: List[Dict[str, Any]],
        evidence_hashes: Optional[List[Dict[str, Any]]] = None,
        completed_actions: Optional[List[str]] = None,
    ) -> str:
        amount_display = (
            f"Rs {amount_val:,.2f}"
            if amount_val
            else "Rs 0.00 (Attempted / No Monetary Loss Reported)"
        )
        evidence_list = [
            ev for ev in (evidence_hashes or []) if isinstance(ev, dict) and ev.get("sha256")
        ]
        if evidence_list:
            evidence_lines = [
                f"   - {ev.get('file_name', 'Evidence')} ({ev.get('size_bytes', 0)} B, {ev.get('recorded_at_utc', 'UTC')}): SHA-256 {ev.get('sha256')}"
                for ev in evidence_list
            ]
            evidence_declaration = (
                "I confirm the above facts are true to the best of my knowledge. "
                "The SHA-256 verified digital evidence files listed in Section 4 are attached for investigation."
            )
        else:
            evidence_lines = [
                "   - No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission."
            ]
            evidence_declaration = (
                "I confirm the above facts are true to the best of my knowledge. "
                "No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission."
            )

        actions_list = [str(a).strip() for a in (completed_actions or []) if str(a or "").strip()]
        if actions_list:
            action_lines = [f"   - [DONE] {act}" for act in actions_list]
        else:
            action_lines = [
                f"   - [PENDING] Initiating containment: {checklist[0]['title'] if checklist else '1930 / Bank Dispute'}"
            ]

        complaint_lines = [
            f"SUB: URGENT CYBERCRIME & FRAUD RECOVERY COMPLAINT — {type_label.upper()} (CASE {case_id})",
            "",
            "To,",
            "The Nodal Cybercrime Officer / Station House Officer (NCRP 1930 Cell)",
            f"And Fraud Risk Management Desk, {clean_platform}",
            "",
            "Respected Sir/Madam,",
            f"I, {clean_victim}, am submitting this urgent complaint regarding an incident of {type_label} that occurred on {clean_dt}.",
            "",
            "1. INCIDENT & FINANCIAL SUMMARY:",
            f"   - Case Reference: {case_id}",
            f"   - Incident Date & Time: {clean_dt}",
            f"   - Scam Category: {type_label}",
            f"   - Affected Bank / Platform: {clean_platform}",
            f"   - Disputed / Loss Amount: {amount_display}",
            f"   - Urgency Assessment: {urgency_level}",
            "",
            "2. INCIDENT NARRATIVE:",
            f"   {clean_summary or 'Suspect attempted fraudulent solicitation using the identifiers listed below.'}",
            "",
            "3. EXTRACTED SUSPECT INDICATORS (IOCs):",
            f"   - Suspect UPI ID(s): {', '.join(iocs['upi_ids']) if iocs.get('upi_ids') else 'None identified'}",
            f"   - Transaction / UTR / Ref ID(s): {', '.join(iocs['utrs']) if iocs.get('utrs') else 'None provided'}",
            f"   - Suspect Phone Number(s): {', '.join(iocs['phones']) if iocs.get('phones') else 'None identified'}",
            f"   - Phishing / Scam URL(s): {', '.join(iocs['urls']) if iocs.get('urls') else 'None identified'}",
            f"   - Email / Social Handle(s): {', '.join(iocs['emails'] + iocs['handles']) if (iocs.get('emails') or iocs.get('handles')) else 'None identified'}",
            "",
            "4. SHA-256 DIGITAL EVIDENCE LOG:",
            *evidence_lines,
            "",
            "5. KEY CONTAINMENT ACTIONS TAKEN:",
            *action_lines,
            "",
            "6. RELIEF REQUESTED:",
            "   a) Logging of this financial cyber fraud report under Helpline 1930 / NCRP so authorities and participating banks can coordinate timely action to attempt to hold or freeze disputed funds (acknowledging that lien marking or recovery is not guaranteed).",
            "   b) Preservation of KYC, IP logs, and transaction trail for investigation under IT Act & BNS fraud provisions.",
            "   c) Blocking of reported scam phone numbers, handles, and phishing URLs via Chakshu / Sanchar Saathi.",
            "",
            evidence_declaration,
            "",
            f"Complainant: {clean_victim}",
            f"Submitted via: KavachNet Incident & Recovery Assistant ({case_id})",
        ]
        return "\n".join(complaint_lines)

    def investigate(
        self,
        scam_type: str = "upi_bank_fraud",
        incident_datetime: str = "",
        amount_inr: Optional[Any] = None,
        suspect_identifiers: str = "",
        victim_name: Optional[str] = None,
        bank_or_platform: Optional[str] = None,
        summary: str = "",
        evidence_hashes: Optional[List[Dict[str, Any]]] = None,
        completed_actions: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        normalized_type = (
            scam_type if scam_type in SCAM_TYPE_LABELS else "upi_bank_fraud"
        )
        type_label = SCAM_TYPE_LABELS[normalized_type]
        clean_summary = " ".join((summary or "").split()).strip()
        clean_suspect = " ".join((suspect_identifiers or "").split()).strip()
        clean_dt = (incident_datetime or "").strip() or datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d %H:%M UTC")
        clean_victim = (victim_name or "").strip() or "Complainant (Name Withheld)"
        clean_platform = (bank_or_platform or "").strip() or "Unspecified Bank / Platform"
        amount_val = self._parse_amount(amount_inr)

        combined_text = "\n".join(
            p for p in (clean_suspect, clean_summary, clean_platform) if p
        )
        iocs = self._extract_iocs(combined_text)
        urgency_level, urgency_note = self._determine_urgency(
            normalized_type, amount_val, combined_text.lower()
        )

        # Deterministic case ID from canonical intake fields
        canonical_key = "|".join(
            [
                normalized_type,
                clean_dt,
                str(amount_val or 0),
                clean_suspect,
                clean_summary,
            ]
        )
        case_id = (
            "KN-CASE-"
            + hashlib.sha256(canonical_key.encode("utf-8")).hexdigest()[:8].upper()
        )

        ioc_count = sum(len(v) for v in iocs.values())

        timeline = [
            {
                "step": 1,
                "time_label": clean_dt,
                "title": f"Incident Triggered • {type_label}",
                "detail": (
                    f"Reported event on {clean_platform}. "
                    + (clean_summary[:220] if clean_summary else "Incident intake logged for investigation.")
                ),
            },
            {
                "step": 2,
                "time_label": "Automated Triage",
                "title": f"Extracted {ioc_count} Suspect Indicator(s)",
                "detail": (
                    f"UPI IDs: {len(iocs['upi_ids'])}, Phones: {len(iocs['phones'])}, "
                    f"URLs: {len(iocs['urls'])}, UTRs: {len(iocs['utrs'])}, "
                    f"Emails/Handles: {len(iocs['emails']) + len(iocs['handles'])}."
                ),
            },
            {
                "step": 3,
                "time_label": f"Urgency: {urgency_level}",
                "title": "First-Hour Containment & Reporting Window",
                "detail": urgency_note,
            },
            {
                "step": 4,
                "time_label": "Recovery Ready",
                "title": "1930 / NCRP Complaint Draft & Evidence Hashing",
                "detail": f"Case {case_id} compiled with formal bank/NCRP complaint draft ready for submission.",
            },
        ]

        checklist = self._build_checklist(
            normalized_type, amount_val, clean_platform, combined_text.lower()
        )

        complaint_draft = self._build_complaint_draft(
            case_id=case_id,
            type_label=type_label,
            clean_victim=clean_victim,
            clean_platform=clean_platform,
            clean_dt=clean_dt,
            amount_val=amount_val,
            urgency_level=urgency_level,
            clean_summary=clean_summary,
            iocs=iocs,
            checklist=checklist,
            evidence_hashes=evidence_hashes,
            completed_actions=completed_actions,
        )

        return {
            "case_id": case_id,
            "scam_type": normalized_type,
            "scam_type_label": type_label,
            "incident_datetime": clean_dt,
            "victim_name": clean_victim,
            "amount_inr": amount_val,
            "bank_or_platform": clean_platform,
            "summary": clean_summary,
            "urgency_level": urgency_level,
            "urgency_note": urgency_note,
            "indicators": iocs,
            "timeline": timeline,
            "checklist": checklist,
            "complaint_draft": complaint_draft,
        }

    def append_demand(
        self,
        *,
        existing_case: Dict[str, Any],
        additional_amount_inr: Optional[Any] = None,
        demand_datetime: str = "",
        demand_note: str = "",
        additional_identifiers: str = "",
        victim_name: Optional[str] = None,
        summary_override: Optional[str] = None,
        evidence_hashes: Optional[List[Dict[str, Any]]] = None,
        completed_actions: Optional[List[str]] = None,
        confirmed: bool = False,
    ) -> Dict[str, Any]:
        """Appends a follow-up scam demand to an active case ONLY when explicitly confirmed."""
        base_case = copy.deepcopy(existing_case)
        if not confirmed:
            return base_case

        clean_note = " ".join((demand_note or "").split()).strip()
        if not clean_note:
            raise ValueError("Please provide details of the additional scammer demand to append.")

        clean_demand_dt = (demand_datetime or "").strip() or datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d %H:%M UTC")
        add_amt = self._parse_amount(additional_amount_inr)
        orig_amt = self._parse_amount(base_case.get("amount_inr"))

        new_iocs = self._extract_iocs(f"{additional_identifiers or ''}\n{clean_note}")
        merged_iocs: Dict[str, List[str]] = {}
        orig_iocs = dict(base_case.get("indicators") or {})
        for key in ("urls", "upi_ids", "phones", "emails", "utrs", "handles"):
            seen: List[str] = []
            for item in list(orig_iocs.get(key) or []) + list(new_iocs.get(key) or []):
                if item not in seen:
                    seen.append(item)
            merged_iocs[key] = seen

        original_timeline = [copy.deepcopy(step) for step in (base_case.get("timeline") or [])]
        next_step_num = (
            max([int(s.get("step", 0)) for s in original_timeline if isinstance(s, dict)], default=0)
            + 1
        )
        amt_label = f" (Rs {add_amt:,.2f})" if add_amt else ""
        followup_timeline_entry = {
            "step": next_step_num,
            "time_label": clean_demand_dt,
            "title": f"Additional Scammer Demand Logged{amt_label}",
            "detail": (
                f"{clean_note} — Stop all further payments immediately; do not transfer additional funds."
            ),
        }
        updated_timeline = [*original_timeline, followup_timeline_entry]

        orig_summary = str(summary_override if summary_override is not None else (base_case.get("summary") or "")).strip()
        demand_addition_line = f"[Follow-up Demand {clean_demand_dt}{amt_label}]: {clean_note}"
        updated_summary = f"{orig_summary} | {demand_addition_line}" if orig_summary else demand_addition_line

        case_id = str(base_case.get("case_id") or "KN-CASE")
        norm_type = str(base_case.get("scam_type") or "upi_bank_fraud")
        type_label = str(
            base_case.get("scam_type_label")
            or SCAM_TYPE_LABELS.get(norm_type, "Cyber Fraud")
        )
        clean_victim = (
            (victim_name or "").strip()
            or str(base_case.get("victim_name") or "").strip()
            or "Complainant (Name Withheld)"
        )
        clean_platform = str(base_case.get("bank_or_platform") or "Unspecified Bank / Platform")
        clean_dt = str(base_case.get("incident_datetime") or clean_demand_dt)
        urgency_level = str(base_case.get("urgency_level") or "HIGH")
        checklist = list(base_case.get("checklist") or [])

        effective_evidence = (
            evidence_hashes
            if evidence_hashes is not None
            else base_case.get("evidence_hashes")
        )

        updated_draft = self._build_complaint_draft(
            case_id=case_id,
            type_label=type_label,
            clean_victim=clean_victim,
            clean_platform=clean_platform,
            clean_dt=clean_dt,
            amount_val=orig_amt,
            urgency_level=urgency_level,
            clean_summary=updated_summary,
            iocs=merged_iocs,
            checklist=checklist,
            evidence_hashes=effective_evidence,
            completed_actions=completed_actions,
        )

        existing_demands = list(base_case.get("follow_up_demands") or [])
        existing_demands.append(
            {
                "demand_datetime": clean_demand_dt,
                "additional_amount_inr": add_amt,
                "demand_note": clean_note,
                "extracted_indicators": new_iocs,
            }
        )

        base_case["summary"] = updated_summary
        base_case["indicators"] = merged_iocs
        base_case["timeline"] = updated_timeline
        base_case["complaint_draft"] = updated_draft
        base_case["follow_up_demands"] = existing_demands
        return base_case

    @staticmethod
    def hash_evidence(
        raw_bytes: bytes,
        file_name: str,
        media_type: str,
    ) -> Dict[str, Any]:
        """Computes deterministic SHA-256 digest in memory without permanent disk storage."""
        if not raw_bytes:
            raise ValueError("Evidence payload is empty.")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        recorded_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        return {
            "sha256": digest,
            "file_name": file_name,
            "size_bytes": len(raw_bytes),
            "media_type": media_type,
            "recorded_at_utc": recorded_at,
        }
