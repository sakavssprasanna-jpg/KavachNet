"""Data-Driven Call Authenticity ML Classifier, Why-Fake Attribution & Continuous Trainer."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = BACKEND_DIR / "data" / "call_training_dataset.json"
LEGACY_DATA_PATH = BACKEND_DIR / "data" / "call_samples.json"
MODEL_DIR = BACKEND_DIR / "models"
MODEL_PATH = MODEL_DIR / "call_verdict_model.joblib"
METRICS_PATH = MODEL_DIR / "call_model_metrics.json"

FAKE_TRAP_TYPES = (
    "payment_fee_demand",
    "group_internship_trap",
    "digital_arrest_impersonation",
    "kyc_otp_qr_trap",
)

REAL_TRAP_TYPES = (
    "genuine_interview_call",
    "genuine_service_call",
    "genuine_casual_call",
)

TRAP_EXPLANATIONS: Dict[str, str] = {
    "payment_fee_demand": (
        "The caller pressures you to pay an upfront fee, security deposit, or verification charge — legitimate organizations never charge candidates or recipients upfront."
    ),
    "group_internship_trap": (
        "The caller relies on informal WhatsApp/Telegram group onboarding, bring-friends pressure, or first-come-first-served scarcity instead of verified hiring."
    ),
    "digital_arrest_impersonation": (
        "The caller claims police, CBI, TRAI, or Customs authority to enforce secrecy or virtual custody — Indian law enforcement never conducts video-call Digital Arrests."
    ),
    "kyc_otp_qr_trap": (
        "The caller asks for an OTP, UPI PIN, QR scan to receive money, or remote screen-sharing app, all of which authorize theft from your account."
    ),
    "genuine_interview_call": (
        "The speech matches a normal interview or academic coordination call with no coercive payment, secrecy, or credential demand."
    ),
    "genuine_service_call": (
        "The speech matches a routine delivery, appointment, or support confirmation without urgent fee or OTP requests."
    ),
    "genuine_casual_call": (
        "The conversation resembles everyday personal or classmate communication with zero scam indicators."
    ),
}

KNOWN_PORTALS = (
    "Naukri",
    "LinkedIn",
    "Indeed",
    "Foundit",
    "Shine",
    "Glassdoor",
    "Instahyre",
    "Internshala",
)

KNOWN_COMPANIES = (
    "TCS",
    "Infosys",
    "Wipro",
    "Zoho",
    "Accenture",
    "Tech Mahindra",
    "Deloitte",
    "Microsoft",
    "Google",
    "Amazon",
    "Razorpay",
    "Atlassian",
    "Swiggy",
    "Freshworks",
    "Flipkart",
    "IBM",
    "Adobe",
    "HDFC",
    "SBI",
    "ICICI",
)

_SAFETY_ITEM_PATTERN = (
    r"(?:security\s+deposits?|registration\s+fees?|training\s+fees?|onboarding\s+fees?|"
    r"laptop\s+fees?|kit\s+fees?|slot(?:\s+booking|\s+reservation)?\s+fees?|interview\s+fees?|"
    r"processing\s+fees?|verification\s+(?:fees?|charges?)|caution\s+deposits?|refundable\s+deposits?|"
    r"upi\s*pins?|atm\s*pins?|mpins?|cvvs?|otps?|qr\s*(?:codes?|scans?)?|"
    r"screen\s*shar(?:e|ing)|anydesk|teamviewer|rustdesk|"
    r"payments?|deposits?|fees?|charges?|money)"
)
_SAFETY_ITEM_RE = re.compile(rf"\b{_SAFETY_ITEM_PATTERN}\b", re.IGNORECASE)

_LIST_SEP = r"(?:\s*,\s*(?:(?:or|and|nor)\s+)?|\s+(?:or|and|nor)\s+)"

_PRE_NEGATION_LIST_RE = re.compile(
    rf"\b(?:no|zero|without(?:\s+any)?|never(?:\s+(?:ask(?:s|ed|ing)?(?:\s+for)?|require(?:s|d)?|need(?:s|ed)?|demand(?:s|ed)?|request(?:s|ed)?|collect(?:s|ed)?|share|pay|scan|charge))?|"
    rf"not(?:\s+(?:ask(?:ing)?(?:\s+for)?|requir(?:e|ing|ed)|request(?:ing|ed)?))?|don't|do\s+not|won't|will\s+not|would\s+never)\b"
    rf"(?:\s+(?:any|your|upfront|hidden|advance|a|an|for|ask(?:ing)?|pay(?:ing)?|shar(?:e|ing)|scan(?:ning)?))*"
    rf"\s+{_SAFETY_ITEM_PATTERN}"
    rf"(?:{_LIST_SEP}(?:(?:any|your|upfront|hidden|advance|a|an|for)\s+)*{_SAFETY_ITEM_PATTERN})*",
    re.IGNORECASE,
)

_POST_NEGATION_LIST_RE = re.compile(
    rf"\b{_SAFETY_ITEM_PATTERN}"
    rf"(?:{_LIST_SEP}{_SAFETY_ITEM_PATTERN})*"
    rf"\s+(?:is|are|was|were|will\s+be)?\s*(?:not|never)\s+(?:required|requested|needed|asked|charged|mandatory|applicable)\b",
    re.IGNORECASE,
)

_HYPOTHETICAL_OR_WARNING_RE = re.compile(
    r"\b(?:if\s+(?:anyone|someone|a\s+caller|anybody|they)\s+(?:asks?|requests?|demands?|tells?)|"
    r"beware\s+of\b|warn(?:ing)?\s+against\b|never\s+(?:share|give|pay|scan|enter)\b|"
    r"do\s+not\s+(?:share|give|pay|scan|enter)\b|don't\s+(?:share|give|pay|scan|enter)\b)",
    re.IGNORECASE,
)

_PAY_NOTHING_RE = re.compile(r"\b(?:pay|transfer|send)\s+nothing\b", re.IGNORECASE)


def _strip_negated_safety_phrases(text: str) -> str:
    """Neutralizes explicitly negated, warned-against, or hypothetical safety terms while preserving positive requests."""
    cleaned = _PRE_NEGATION_LIST_RE.sub(" safe_negated_policy ", text)
    cleaned = _POST_NEGATION_LIST_RE.sub(" safe_negated_policy ", cleaned)
    cleaned = _PAY_NOTHING_RE.sub(" safe_negated_policy ", cleaned)

    # Handle hypotheticals / safety warnings without touching contrast clauses after 'but/however/except/instead'
    out_parts: List[str] = []
    for clause in re.split(r"(?<=[.!?])\s+|\n+|;", cleaned):
        sub_clauses = re.split(r"\b(but|however|except|instead)\b", clause, flags=re.IGNORECASE)
        rebuilt: List[str] = []
        for seg in sub_clauses:
            if seg.lower() in {"but", "however", "except", "instead"}:
                rebuilt.append(seg)
            elif _HYPOTHETICAL_OR_WARNING_RE.search(seg):
                rebuilt.append(_SAFETY_ITEM_RE.sub(" safe_negated_policy ", seg))
            else:
                rebuilt.append(seg)
        out_parts.append("".join(rebuilt))
    return " ".join(out_parts)


def _find_matching_clauses(clean_text: str, patterns: Tuple[str, ...]) -> List[str]:
    clauses = [
        c.strip()
        for c in re.split(r"(?<=[.!?])\s+|\n+|;", clean_text)
        if c.strip()
    ]
    hits: List[str] = []
    for clause in clauses:
        sanitized = _strip_negated_safety_phrases(clause).lower()
        if any(p in sanitized for p in patterns):
            hits.append(clause)
    return hits


def _extract_call_context_entities(clean_text: str) -> Dict[str, Optional[str]]:
    lower = clean_text.lower()
    portal = next((p for p in KNOWN_PORTALS if p.lower() in lower), None)
    company = next(
        (c for c in KNOWN_COMPANIES if re.search(rf"\b{re.escape(c)}\b", clean_text, re.IGNORECASE)),
        None,
    )
    if not company:
        m_comp = re.search(
            r"\b(?:calling\s+from|from)\s+([A-Z][A-Za-z0-9&]{2,22}(?:\s+[A-Z][A-Za-z0-9&]{2,18})?)\s+(?:HR|Talent|Recruiting|Recruitment|Team)\b",
            clean_text,
        )
        if m_comp:
            cand = m_comp.group(1).strip()
            if cand.lower() not in {"naukri", "linkedin", "indeed", "campus", "your"}:
                company = cand

    round_type: Optional[str] = None
    if any(k in lower for k in ("face to face", "face-to-face", "f2f", "in-person", "in person")):
        round_type = "face-to-face interview round"
    elif any(k in lower for k in ("walk-in", "walk in")):
        round_type = "walk-in interview"
    elif any(k in lower for k in ("technical round", "coding round", "system design", "tech panel")):
        round_type = "technical interview round"
    elif any(k in lower for k in ("hr round", "hr screening", "screening call", "hr discussion")):
        round_type = "HR screening call"

    role: Optional[str] = None
    m_role = re.search(
        r"\bfor\s+(?:the|a|an)\s+([A-Za-z0-9+/.-]+(?:\s+[A-Za-z0-9+/.-]+){0,3})\s+(?:role|position|opening|profile)\b",
        clean_text,
        re.IGNORECASE,
    )
    if m_role:
        role = m_role.group(1).strip()

    is_hr_context = any(
        k in lower
        for k in (
            "hr ",
            "hr,",
            "human resources",
            "recruiting",
            "recruitment",
            "careers portal",
            "application id",
            "candidate profile",
            "internship",
            "onboarding",
            "offer acceptance",
            "joining day",
        )
    )

    authority: Optional[str] = None
    if any(k in lower for k in ("cbi", "trai", "cyber crime", "police", "customs", "enforcement directorate", "supreme court")):
        if "trai" in lower and "cbi" in lower:
            authority = "TRAI / CBI"
        elif "cbi" in lower:
            authority = "CBI"
        elif "trai" in lower:
            authority = "TRAI"
        elif "cyber crime" in lower or "police" in lower:
            authority = "Police / Cyber Crime"
        elif "customs" in lower:
            authority = "Customs"
        else:
            authority = "Government / Legal Authority"
    elif not is_hr_context and any(
        re.search(rf"\b{re.escape(k)}\b", lower)
        for k in ("rbi", "sbi", "hdfc", "icici", "bank", "upi", "paytm", "phonepe", "gpay", "yono", "credit card", "debit card")
    ):
        authority = "Bank / UPI Support"

    return {
        "portal": portal,
        "company": company,
        "round_type": round_type,
        "role": role,
        "authority": authority,
    }


def _analyze_intent_and_escalation(clean_text: str) -> Dict[str, Any]:
    """Separates standard recruitment/service intent from verified transcript escalation triggers."""
    lower = clean_text.lower()
    clauses = [
        c.strip()
        for c in re.split(r"(?<=[.!?])\s+|\n+|;", clean_text)
        if c.strip()
    ]
    sanitized_lower = _strip_negated_safety_phrases(clean_text).lower()
    negated_clauses = [
        c for c in clauses if _PRE_NEGATION_LIST_RE.search(c) or _POST_NEGATION_LIST_RE.search(c)
    ]

    recruitment_signals: List[str] = []
    recruitment_evidence: List[str] = []

    def _add_rec_signal(label: str, kws: Tuple[str, ...]) -> None:
        matched_c = [c for c in clauses if any(k in c.lower() for k in kws)]
        if matched_c:
            recruitment_signals.append(label)
            for mc in matched_c:
                if mc not in recruitment_evidence:
                    recruitment_evidence.append(mc)

    _add_rec_signal(
        f"{next((p for p in KNOWN_PORTALS if p.lower() in lower), 'Official')} / candidate profile follow-up",
        (
            "naukri",
            "linkedin",
            "indeed",
            "foundit",
            "shine",
            "glassdoor",
            "instahyre",
            "careers portal",
            "company careers portal",
            "recruitment portal",
            "official portal",
            "application id",
            "candidate id",
            "candidate profile",
            "update your profile",
            "internship application",
            "job application",
            "shortlisted",
            "your profile",
            "upload your resume",
            "upload your updated resume",
        ),
    )

    _add_rec_signal(
        "Structured interview or HR onboarding process",
        (
            "face to face",
            "face-to-face",
            "f2f",
            "walk-in",
            "walk in",
            "in-person",
            "in person",
            "technical round",
            "technical interview",
            "interview result",
            "hr round",
            "managerial round",
            "coding round",
            "panel round",
            "system design",
            "office reception",
            "interview schedule",
            "screening call",
            "hiring manager",
            "microsoft teams",
            "google meet",
            "webex",
            "offer acceptance",
            "joining day",
            "hr onboarding",
            "onboarding team",
            "background verification",
        ),
    )

    _add_rec_signal(
        "Standard HR screening parameters (CTC, notice period, or relocation)",
        (
            "current ctc",
            "expected ctc",
            "ctc",
            "salary expectation",
            "current compensation",
            "notice period",
            "serving notice",
            "immediate joiner",
            "relocation",
            "relocate",
            "preferred location",
        ),
    )

    has_official_or_negated_fee = (
        any(
            k in lower
            for k in (
                "official email",
                "corporate email",
                "company email",
                "recruitment email",
                "official recruitment email",
                "calendar invite",
                "official hr domain",
                "careers.tcs.com",
                "careers portal",
                "recruitment portal",
                "official careers",
            )
        )
        or bool(negated_clauses)
    )
    if has_official_or_negated_fee:
        matched_c = [
            c
            for c in clauses
            if any(
                k in c.lower()
                for k in (
                    "official email",
                    "corporate email",
                    "company email",
                    "recruitment email",
                    "official recruitment email",
                    "calendar invite",
                    "official hr domain",
                    "careers.tcs.com",
                    "careers portal",
                    "recruitment portal",
                    "official careers",
                )
            )
        ] + negated_clauses
        recruitment_signals.append(
            "Official careers portal / corporate email invite or explicit zero-fee/zero-OTP policy"
        )
        for mc in matched_c:
            if mc not in recruitment_evidence:
                recruitment_evidence.append(mc)

    service_signals: List[str] = []
    if any(
        k in lower
        for k in (
            "delivery partner",
            "delivery executive",
            "main gate",
            "apartment gate",
            "appointment",
            "technician",
            "service center",
            "branch counter",
            "library",
            "passbook",
        )
    ):
        service_signals.append("Routine delivery, appointment, or branch service coordination")

    casual_signals: List[str] = []
    if any(
        k in lower
        for k in (
            "hostel",
            "canteen",
            "mom",
            "dad",
            "amma",
            "roommate",
            "class notes",
            "lecture",
            "cricket",
            "badminton",
        )
    ):
        casual_signals.append("Everyday personal, family, or classmate communication")

    escalation_triggers: List[Dict[str, Any]] = []

    def _add_trigger(kind: str, severity: str, label: str, match: str, ev_clauses: List[str]) -> None:
        escalation_triggers.append(
            {
                "kind": kind,
                "severity": severity,
                "label": label,
                "match": match,
                "evidence": ev_clauses[:2],
            }
        )

    # 1. Upfront Fee / Deposit
    fee_patterns = (
        "registration fee",
        "security deposit",
        "refundable deposit",
        "refundable security",
        "refundable interview security deposit",
        "training fee",
        "laptop fee",
        "kit fee",
        "onboarding fee",
        "slot booking fee",
        "slot reservation fee",
        "pay-to-book",
        "pay to book",
        "interview fee",
        "verification charge",
        "verification fee",
        "caution deposit",
        "id card fee",
        "processing fee",
        "clearance fee",
        "stamp duty",
        "examination fee",
        "bond fee",
        "activation deposit",
        "activation charge",
        "handling fee",
        "redelivery charge",
        "caution fee",
    )
    fee_match = next((p for p in fee_patterns if p in sanitized_lower), None)
    fee_clauses = _find_matching_clauses(clean_text, fee_patterns)
    if not fee_match:
        m_pay = re.search(
            r"\b(?:pay|transfer|send|deposit)\s+(?:a\s+)?(?:refundable\s+)?(?:rs\.?|₹|inr|rupees)?\s*[\d,]{2,8}\b",
            sanitized_lower,
        )
        if m_pay:
            fee_match = m_pay.group(0)
            fee_clauses = [
                c
                for c in clauses
                if re.search(
                    r"\b(?:pay|transfer|send|deposit)\s+(?:a\s+)?(?:refundable\s+)?(?:rs\.?|₹|inr|rupees)?\s*[\d,]{2,8}\b",
                    _strip_negated_safety_phrases(c).lower(),
                )
            ]
    if fee_match:
        _add_trigger(
            "upfront_fee",
            "high",
            f"Demands upfront fee, deposit, or payment ('{fee_match}')",
            fee_match,
            fee_clauses,
        )

    # 2. Task Group / Referral Pressure
    group_patterns = (
        "telegram group",
        "telegram channel",
        "telegram task",
        "task group",
        "prepaid task",
        "prepaid orders",
        "like youtube",
        "instagram reels",
        "rating apps",
        "rate google maps",
        "bring friends",
        "bring your friends",
        "refer friends",
        "refer four friends",
        "refer five friends",
        "invite five",
        "invite classmates",
        "add five",
        "add ten",
        "five to six members",
        "first come first serve",
        "first-come-first-served",
        "first come first served",
        "whatsapp hr group",
        "whatsapp hr task group",
        "join our whatsapp group",
        "join our whatsapp hr",
    )
    group_match = next((p for p in group_patterns if p in sanitized_lower), None)
    if group_match:
        _add_trigger(
            "task_group_referral",
            "high",
            f"Pushes informal WhatsApp/Telegram task group or referral pressure ('{group_match}')",
            group_match,
            _find_matching_clauses(clean_text, group_patterns),
        )

    # 3. Direct Offer Without Interview
    direct_offer_patterns = (
        "without interview",
        "without any interview",
        "without any technical interview",
        "no interview",
        "direct selection",
        "guaranteed direct selection",
        "guaranteed mnc offer",
        "guaranteed offer",
        "without exam",
        "without technical round",
    )
    direct_match = next((p for p in direct_offer_patterns if p in sanitized_lower), None)
    if direct_match:
        _add_trigger(
            "direct_offer_no_interview",
            "high",
            f"Promises guaranteed job/offer bypassing real interviews ('{direct_match}')",
            direct_match,
            _find_matching_clauses(clean_text, direct_offer_patterns),
        )

    # 4. OTP / Password Credential Request (strictly non-negated and explicit request context)
    otp_clauses: List[str] = []
    otp_match: Optional[str] = None
    for clause in clauses:
        s_cl = _strip_negated_safety_phrases(clause).lower()
        m_otp = re.search(
            r"\b(?:share|tell|read\s+out|send|give|provide|enter|confirm|verify)\b[^.!?;]{0,40}\b(?:otp|one-time\s+password|mpin|atm\s*pin|cvv|netbanking\s+password)\b"
            r"|\b(?:otp|mpin|atm\s*pin|cvv|netbanking\s+password)\b[^.!?;]{0,30}\b(?:now|immediately|call|verify|unblock|activate|cancel)\b",
            s_cl,
        )
        if m_otp:
            otp_match = otp_match or m_otp.group(0).strip()
            otp_clauses.append(clause)
    if otp_match:
        _add_trigger(
            "otp_credential_request",
            "high",
            f"Requests sensitive OTP, PIN, CVV, or banking password ('{otp_match}')",
            otp_match,
            otp_clauses,
        )

    # 5. UPI PIN / QR Payment Trap
    qr_patterns = (
        "upi pin",
        "scan the qr",
        "scan this qr",
        "qr code",
        "qr scan",
        "collect request",
        "rbi escrow",
        "escrow verification",
        "escrow account",
    )
    qr_clauses = _find_matching_clauses(clean_text, qr_patterns)
    qr_match = next((p for p in qr_patterns if p in sanitized_lower), None)
    if qr_match:
        _add_trigger(
            "upi_pin_qr_trap",
            "high",
            f"Requests UPI PIN, QR scan, or escrow transfer ('{qr_match}')",
            qr_match,
            qr_clauses,
        )

    # 6. Remote Access / APK Request
    remote_patterns = (
        "anydesk",
        "teamviewer",
        "rustdesk",
        "screen share",
        "screen sharing",
        "install the apk",
        "install apk",
    )
    remote_match = next((p for p in remote_patterns if p in sanitized_lower), None)
    if remote_match:
        _add_trigger(
            "remote_access_request",
            "high",
            f"Requests remote screen-sharing tool or unknown APK install ('{remote_match}')",
            remote_match,
            _find_matching_clauses(clean_text, remote_patterns),
        )

    # 7. Authority Impersonation / Digital Arrest Coercion
    auth_patterns = (
        "digital arrest",
        "non-bailable warrant",
        "arrest warrant",
        "cbi",
        "trai headquarters",
        "mumbai cyber crime",
        "mdma drugs",
        "money laundering",
        "narcotics",
        "supreme court investigation",
        "skype video call",
        "virtual custody",
    )
    auth_match = next((p for p in auth_patterns if p in sanitized_lower), None)
    if auth_match:
        _add_trigger(
            "authority_impersonation_coercion",
            "high",
            f"Law-enforcement or telecom impersonation / coercion ('{auth_match}')",
            auth_match,
            _find_matching_clauses(clean_text, auth_patterns),
        )

    # 8. Artificial Urgency / Secrecy
    urgency_patterns = (
        "do not disconnect",
        "do not hang up",
        "do not tell anyone",
        "do not inform family",
        "within 20 minutes",
        "within 30 minutes",
        "within 10 minutes",
        "within 15 minutes",
        "offer will be cancelled",
        "slot will be cancelled",
        "seats closing tonight",
        "last 5 slots",
        "blocked tonight",
    )
    urg_match = next((p for p in urgency_patterns if p in sanitized_lower), None)
    if urg_match:
        _add_trigger(
            "artificial_urgency",
            "medium",
            f"Applies artificial urgency or secrecy pressure ('{urg_match}')",
            urg_match,
            _find_matching_clauses(clean_text, urgency_patterns),
        )

    return {
        "entities": _extract_call_context_entities(clean_text),
        "recruitment_signals": recruitment_signals,
        "recruitment_evidence": recruitment_evidence,
        "service_signals": service_signals,
        "casual_signals": casual_signals,
        "negated_clauses": negated_clauses,
        "escalation_triggers": escalation_triggers,
    }


def _build_structured_evidence(
    clean_text: str,
    intent_info: Dict[str, Any],
    context_insufficient: bool,
) -> Dict[str, Dict[str, Any]]:
    """Produces DETECTED / NOT_DETECTED / UNKNOWN evidence map strictly from transcript content."""
    triggers_by_kind: Dict[str, Dict[str, Any]] = {
        t["kind"]: t for t in intent_info.get("escalation_triggers", [])
    }
    negated_clauses: List[str] = intent_info.get("negated_clauses", [])

    def _entry(kind: str, not_detected_note: str, unknown_when_sparse: bool = False) -> Dict[str, Any]:
        if kind in triggers_by_kind:
            trig = triggers_by_kind[kind]
            return {
                "status": "DETECTED",
                "evidence": trig.get("evidence") or [trig["match"]],
                "detail": trig["label"],
            }
        if negated_clauses:
            return {
                "status": "NOT_DETECTED",
                "evidence": negated_clauses[:2],
                "detail": f"Explicitly stated not requested: {negated_clauses[0]}",
            }
        if context_insufficient and unknown_when_sparse:
            return {
                "status": "UNKNOWN",
                "evidence": [],
                "detail": "Insufficient call details to confirm or rule out this risk signal.",
            }
        return {
            "status": "NOT_DETECTED",
            "evidence": [],
            "detail": not_detected_note,
        }

    rec_ev = intent_info.get("recruitment_evidence", [])
    if rec_ev and not context_insufficient:
        rec_entry = {
            "status": "DETECTED",
            "evidence": rec_ev[:3],
            "detail": "; ".join(intent_info.get("recruitment_signals", [])),
        }
    elif context_insufficient:
        rec_entry = {
            "status": "UNKNOWN",
            "evidence": [],
            "detail": "Caller mentions an opening or follow-up without verifiable company/portal/interview details.",
        }
    else:
        rec_entry = {
            "status": "NOT_DETECTED",
            "evidence": [],
            "detail": "No recruitment screening context in transcript.",
        }

    return {
        "upfront_fee": _entry("upfront_fee", "No fee, deposit, or payment demand found in transcript.", unknown_when_sparse=True),
        "otp_credential_request": _entry("otp_credential_request", "No OTP, PIN, CVV, or password request found in transcript."),
        "upi_pin_qr_trap": _entry("upi_pin_qr_trap", "No UPI PIN, QR scan, or escrow transfer request found in transcript."),
        "remote_access_request": _entry("remote_access_request", "No AnyDesk, TeamViewer, or screen-sharing request found in transcript."),
        "task_group_or_direct_offer": (
            _entry("task_group_referral", "No informal task-group or referral demand found in transcript.")
            if "task_group_referral" in triggers_by_kind
            else _entry("direct_offer_no_interview", "No informal task-group or bypass-interview offer found in transcript.")
        ),
        "authority_impersonation_coercion": _entry("authority_impersonation_coercion", "No law-enforcement or digital arrest coercion found in transcript."),
        "artificial_urgency": _entry("artificial_urgency", "No countdown deadline or secrecy threat found in transcript."),
        "genuine_recruitment_context": rec_entry,
    }


def _resolve_call_category(
    verdict: str,
    trap_type: str,
    intent_info: Dict[str, Any],
    clean_text: str,
) -> str:
    if verdict == "UNABLE_TO_VERIFY" or trap_type == "no_speech_detected":
        return "Unverified Media (No Speech)"
    if verdict == "NEEDS_CONTEXT":
        return "Insufficient Context — Needs Verification"

    entities = intent_info["entities"]
    portal = entities.get("portal")
    recruitment_signals = intent_info["recruitment_signals"]
    lower = clean_text.lower()
    trigger_kinds = {t["kind"] for t in intent_info.get("escalation_triggers", [])}

    if verdict == "REAL_CALL":
        if recruitment_signals or trap_type == "genuine_interview_call":
            if portal:
                return f"Genuine {portal} / HR Recruitment Call"
            if any(k in lower for k in ("application id", "careers portal", "onboarding", "offer acceptance", "face to face", "face-to-face", "walk-in", "hr", "ctc", "notice period")):
                return "Genuine HR / Recruitment Onboarding Call"
            return "Genuine Interview / Academic Call"
        if trap_type == "genuine_service_call":
            return "Genuine Service / Delivery Call"
        return "Genuine Personal / Routine Call"

    if verdict == "SUSPICIOUS" and not trigger_kinds:
        return "Suspicious Unverified Call (Needs Verification)"

    is_job_context = bool(recruitment_signals) or any(
        k in lower for k in ("naukri", "linkedin", "job", "hr", "interview", "internship", "offer", "ctc")
    )
    if "authority_impersonation_coercion" in trigger_kinds or (verdict == "FAKE_CALL" and trap_type == "digital_arrest_impersonation"):
        return "Digital Arrest / Authority Impersonation"
    if "remote_access_request" in trigger_kinds or "otp_credential_request" in trigger_kinds or "upi_pin_qr_trap" in trigger_kinds or (verdict == "FAKE_CALL" and trap_type == "kyc_otp_qr_trap"):
        return "Job Payroll / KYC OTP & QR Trap" if is_job_context else "KYC / OTP / QR Payment Trap"
    if "task_group_referral" in trigger_kinds or "direct_offer_no_interview" in trigger_kinds or (verdict == "FAKE_CALL" and trap_type == "group_internship_trap"):
        return "Telegram / WhatsApp Job & Group Trap"
    if "upfront_fee" in trigger_kinds or (verdict == "FAKE_CALL" and trap_type == "payment_fee_demand"):
        return "Fake Job / Registration Fee Scam" if is_job_context else "Upfront Fee / Deposit Scam"
    return "Suspicious Unverified Call"


def _build_authentic_signals(
    verdict: str,
    trap_type: str,
    intent_info: Dict[str, Any],
) -> List[str]:
    if verdict != "REAL_CALL":
        return []

    signals: List[str] = list(intent_info["recruitment_signals"])
    if not signals:
        signals.extend(intent_info["service_signals"])
    if not signals:
        signals.extend(intent_info["casual_signals"])
    if not signals:
        if trap_type == "genuine_interview_call":
            signals.append("Standard interview or academic scheduling without coercive triggers")
        elif trap_type == "genuine_service_call":
            signals.append("Routine delivery, appointment, or support coordination")
        else:
            signals.append("Everyday conversational phrasing with no fraud markers")

    negated = intent_info.get("negated_clauses", [])
    if negated:
        signals.append(f"Caller explicitly stated no fees/OTP/QR required: \"{negated[0]}\"")
    else:
        signals.append("No upfront fee, OTP, UPI PIN, QR scan, or task-group demands detected")
    return list(dict.fromkeys(signals))[:5]


def _build_call_progression(
    clean_text: str,
    verdict: str,
    trap_type: str,
    intent_info: Dict[str, Any],
) -> List[Dict[str, str]]:
    """Builds independent 3-stage timeline: Opening Hook -> Core Discussion -> Final Ask / Escalation."""
    clauses = [
        c.strip()
        for c in re.split(r"(?<=[.!?])\s+|\n+|;", clean_text)
        if c.strip()
    ]
    if not clauses:
        return []

    n = len(clauses)
    if n >= 3:
        s1_text = " ".join(clauses[: max(1, n // 3)])
        s2_text = " ".join(clauses[max(1, n // 3) : max(2, (2 * n) // 3)])
        s3_text = " ".join(clauses[max(2, (2 * n) // 3) :])
    elif n == 2:
        s1_text, s2_text, s3_text = clauses[0], clauses[0], clauses[1]
    else:
        s1_text = clauses[0]
        s2_text = ""
        s3_text = ""

    def _quote(txt: str) -> str:
        t = txt.strip()
        return t if len(t) <= 105 else f"{t[:102]}..."

    s1_info = _analyze_intent_and_escalation(s1_text)
    s2_info = _analyze_intent_and_escalation(s2_text) if s2_text else {"escalation_triggers": [], "recruitment_signals": [], "service_signals": [], "casual_signals": [], "negated_clauses": []}
    s3_info = _analyze_intent_and_escalation(s3_text) if s3_text else {"escalation_triggers": [], "recruitment_signals": [], "service_signals": [], "casual_signals": [], "negated_clauses": []}
    entities = intent_info["entities"]

    # Stage 1: Opening Hook (evaluated on s1_text)
    s1_high = [t for t in s1_info["escalation_triggers"] if t["severity"] == "high"]
    if any(t["kind"] == "authority_impersonation_coercion" for t in s1_high):
        stage1 = {
            "stage": "Opening Hook",
            "status": "danger",
            "detail": f"Caller opens with {entities.get('authority') or 'authority'} impersonation/threat: \"{_quote(s1_text)}\"",
        }
    elif s1_high:
        stage1 = {
            "stage": "Opening Hook",
            "status": "danger",
            "detail": f"Opening already contains {s1_high[0]['label'].lower()}: \"{_quote(s1_text)}\"",
        }
    elif verdict == "NEEDS_CONTEXT":
        stage1 = {
            "stage": "Opening Hook",
            "status": "caution",
            "detail": f"Unverified outreach without company/portal verification: \"{_quote(s1_text)}\"",
        }
    elif verdict in {"FAKE_CALL", "SUSPICIOUS"}:
        stage1 = {
            "stage": "Opening Hook",
            "status": "caution",
            "detail": f"Opens with plausible framing before later escalation: \"{_quote(s1_text)}\"",
        }
    else:
        stage1 = {
            "stage": "Opening Hook",
            "status": "safe",
            "detail": f"Routine opening context with no coercive markers: \"{_quote(s1_text)}\"",
        }

    # Stage 2: Core Discussion (evaluated independently on s2_text)
    if not s2_text or (verdict == "NEEDS_CONTEXT" and n <= 2):
        stage2 = {
            "stage": "Core Discussion",
            "status": "unknown",
            "detail": "INSUFFICIENT_CONTEXT: Transcript has too few details in the middle segment to verify a full discussion.",
        }
    else:
        s2_triggers = s2_info["escalation_triggers"]
        s2_high = [t for t in s2_triggers if t["severity"] == "high"]
        if s2_high:
            stage2 = {
                "stage": "Core Discussion",
                "status": "danger",
                "detail": f"{s2_high[0]['label']}: \"{_quote(s2_text)}\"",
            }
        elif s2_triggers:
            stage2 = {
                "stage": "Core Discussion",
                "status": "caution",
                "detail": f"{s2_triggers[0]['label']}: \"{_quote(s2_text)}\"",
            }
        elif verdict in {"FAKE_CALL", "SUSPICIOUS"}:
            stage2 = {
                "stage": "Core Discussion",
                "status": "caution",
                "detail": f"Mid-call discussion sets up unverified verification/action: \"{_quote(s2_text)}\"",
            }
        else:
            stage2 = {
                "stage": "Core Discussion",
                "status": "safe",
                "detail": f"Standard discussion without pressure or sensitive asks: \"{_quote(s2_text)}\"",
            }

    # Stage 3: Final Ask / Escalation (evaluated independently on s3_text)
    if not s3_text:
        stage3 = {
            "stage": "Final Ask / Escalation",
            "status": "unknown",
            "detail": "INSUFFICIENT_CONTEXT: No distinct closing ask or escalation clause present in transcript.",
        }
    else:
        s3_triggers = s3_info["escalation_triggers"]
        s3_high = [t for t in s3_triggers if t["severity"] == "high"]
        if s3_high:
            stage3 = {
                "stage": "Final Ask / Escalation",
                "status": "danger",
                "detail": f"Escalates when caller {s3_high[0]['label'][0].lower() + s3_high[0]['label'][1:]}: \"{_quote(s3_text)}\"",
            }
        elif s3_triggers:
            stage3 = {
                "stage": "Final Ask / Escalation",
                "status": "caution",
                "detail": f"{s3_triggers[0]['label']}: \"{_quote(s3_text)}\"",
            }
        elif verdict == "NEEDS_CONTEXT":
            stage3 = {
                "stage": "Final Ask / Escalation",
                "status": "unknown",
                "detail": f"INSUFFICIENT_CONTEXT: Closing line requests contact/follow-up without explicit fee or official verification: \"{_quote(s3_text)}\"",
            }
        elif verdict in {"FAKE_CALL", "SUSPICIOUS"}:
            stage3 = {
                "stage": "Final Ask / Escalation",
                "status": "caution",
                "detail": f"Closing segment reviewed alongside earlier risk triggers: \"{_quote(s3_text)}\"",
            }
        else:
            stage3 = {
                "stage": "Final Ask / Escalation",
                "status": "safe",
                "detail": f"Concludes cleanly with zero payment, OTP, or QR demands: \"{_quote(s3_text)}\"",
            }

    return [stage1, stage2, stage3]


def _build_trap_check_questions(
    clean_text: str,
    verdict: str,
    trap_type: str,
    intent_info: Dict[str, Any],
) -> List[Dict[str, str]]:
    """Generates context-specific verification questions grounded in detected uncertainty and signals."""
    lower = clean_text.lower()
    entities = intent_info["entities"]
    portal = entities.get("portal")
    company = entities.get("company")
    round_type = entities.get("round_type")
    role = entities.get("role")
    authority = entities.get("authority")

    org_label = company or "the company"
    portal_label = portal or "the official careers portal"
    role_label = f" for the {role} role" if role else ""
    trigger_kinds = {t["kind"] for t in intent_info.get("escalation_triggers", [])}

    items: List[Dict[str, str]] = []

    is_recruitment = (
        bool(intent_info["recruitment_signals"])
        or trap_type in {"genuine_interview_call", "group_internship_trap"}
        or any(k in lower for k in ("naukri", "linkedin", "interview", "hr", "ctc", "notice period", "walk-in", "face to face", "internship", "job", "offer", "application id", "careers portal", "resume", "opening"))
    )
    is_digital_arrest = "authority_impersonation_coercion" in trigger_kinds or trap_type == "digital_arrest_impersonation" or authority in {"TRAI / CBI", "CBI", "TRAI", "Police / Cyber Crime", "Customs", "Government / Legal Authority"}
    is_bank_otp = (
        "otp_credential_request" in trigger_kinds
        or "upi_pin_qr_trap" in trigger_kinds
        or "remote_access_request" in trigger_kinds
        or authority == "Bank / UPI Support"
    )

    if is_digital_arrest:
        auth_label = authority or "the claimed agency"
        items.append(
            {
                "question": f"What is your official {auth_label} station landline, badge ID, and written notice number so I can verify via official government directories?",
                "safe_reply": "Provides a verifiable landline listed on an official .gov.in website and supports in-person verification.",
                "scammer_reply": "Refuses callback, cites secrecy, or threatens immediate arrest if you hang up.",
            }
        )
        items.append(
            {
                "question": "Why are you asking me to stay on a video call or avoid informing family/counsel?",
                "safe_reply": "Real law enforcement never conducts video 'Digital Arrests' or forbids speaking to family or a lawyer.",
                "scammer_reply": "Insists you keep camera on alone and warns of a non-bailable warrant within minutes.",
            }
        )
        if "upfront_fee" in trigger_kinds or "upi_pin_qr_trap" in trigger_kinds:
            items.append(
                {
                    "question": "Why would a genuine legal investigation ask for an escrow transfer or UPI payment?",
                    "safe_reply": "Government authorities never collect verification deposits or escrow transfers from citizens.",
                    "scammer_reply": "Claims the transfer is a 'temporary audit' that will be refunded right after clearance.",
                }
            )
        if len(items) < 3:
            items.append(
                {
                    "question": "Can you mail or issue a formal physical summons to my registered address instead of demanding action on this call?",
                    "safe_reply": "Confirms formal written legal notices are served through official court or station channels.",
                    "scammer_reply": "Claims instant digital compliance is mandatory and refuses formal written notice.",
                }
            )
    elif is_bank_otp and not is_recruitment:
        items.append(
            {
                "question": f"What is the official {company or 'bank'} service ticket ID so I can verify it directly inside my official banking app or branch?",
                "safe_reply": "Encourages you to log into the official banking app or visit your home branch without urgency.",
                "scammer_reply": "Claims your account will be blocked tonight unless you complete verification on this call.",
            }
        )
        items.append(
            {
                "question": "Why does this call request an OTP, UPI PIN, QR scan, or screen-sharing app instead of in-app verification?",
                "safe_reply": "Legitimate banks never ask for OTP, PIN, CVV, or screen-sharing codes over a call, and receiving money never needs a QR scan.",
                "scammer_reply": "Claims the OTP or QR scan is needed to unblock KYC or credit a refund.",
            }
        )
        items.append(
            {
                "question": "Can I disconnect now and call the published customer-care number printed on the back of my card or official bank website?",
                "safe_reply": "Welcomes independent callback on the official published helpline.",
                "scammer_reply": "Pressures you not to hang up or warns that disconnecting triggers an instant account freeze.",
            }
        )
    elif is_recruitment:
        items.append(
            {
                "question": f"Can you share the official job ID and confirm this outreach via {org_label}'s verified corporate email or official careers portal?",
                "safe_reply": "Shares the verifiable job ID and sends confirmation from an official corporate domain or careers portal.",
                "scammer_reply": "Uses personal WhatsApp/Gmail only and avoids pointing to an official careers listing.",
            }
        )
        if "application id" in lower or "careers portal" in lower or "recruitment portal" in lower or "kyc documentation" in lower or "onboarding" in lower:
            items.append(
                {
                    "question": "Can I submit or verify my application ID, resume, and onboarding documents directly on the official careers portal?",
                    "safe_reply": "Yes — instructs you to log into the official company careers/onboarding portal rather than sending sensitive credentials over chat.",
                    "scammer_reply": "Pushes you to send OTPs, bank PINs, or payment links over WhatsApp instead of the official portal.",
                }
            )
        elif round_type:
            items.append(
                {
                    "question": f"What is {org_label}'s office venue/panel details for the {round_type}{role_label}, and can I verify them via {org_label}'s official HR contact?",
                    "safe_reply": "Provides verifiable office address, reception/panel details, and official HR contact info.",
                    "scammer_reply": "Withholds verifiable details or demands an upfront slot-booking fee to release the schedule.",
                }
            )
        else:
            items.append(
                {
                    "question": f"What are the exact technical and HR evaluation rounds{role_label} after this {portal_label} call?",
                    "safe_reply": "Outlines standard interview rounds cleanly without bypassing assessments.",
                    "scammer_reply": "Promises guaranteed selection without interviews or pushes a WhatsApp/Telegram task group.",
                }
            )
        items.append(
            {
                "question": f"Can you confirm whether any registration, security deposit, training, or onboarding payment is required at any stage?",
                "safe_reply": "Confirms zero candidate fees at every stage of hiring and onboarding.",
                "scammer_reply": "Asks for a 'refundable' security deposit, registration fee, or kit payment before proceeding.",
            }
        )
    else:
        items.append(
            {
                "question": "What is the caller's full name, organization, and published official contact number so I can verify independently?",
                "safe_reply": "Clearly states organization details and supports verification via published official channels.",
                "scammer_reply": "Avoids giving verifiable details or pressures immediate action without verification.",
            }
        )
        items.append(
            {
                "question": "Can you share an official order, ticket, or reference ID that I can check directly inside the official app or email?",
                "safe_reply": "Provides a verifiable reference ID visible in your official app or email.",
                "scammer_reply": "Refuses written reference details and insists on handling everything immediately over the phone.",
            }
        )
        items.append(
            {
                "question": "Does this request involve any payment, deposit, OTP, UPI PIN, or external link?",
                "safe_reply": "Confirms no payment, OTP, or PIN is needed.",
                "scammer_reply": "Demands urgent payment, OTP sharing, or clicking an unverified link.",
            }
        )

    return items[:4]


def _normalize_label(raw: Any) -> int:
    if isinstance(raw, bool):
        return 1 if raw else 0
    if isinstance(raw, (int, float)):
        return 1 if int(raw) == 1 else 0
    s = str(raw or "").strip().lower()
    if s in {"1", "fake", "fake_call", "fake_scam", "scam", "fraud", "trap"}:
        return 1
    return 0


def _verdict_from_probability(prob: float) -> str:
    if prob >= 0.65:
        return "FAKE_CALL"
    if prob >= 0.38:
        return "SUSPICIOUS"
    return "REAL_CALL"


def _load_dataset_rows() -> List[Dict[str, Any]]:
    path = DATA_PATH if DATA_PATH.exists() else LEGACY_DATA_PATH
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as f:
        rows = json.load(f)
    return [r for r in rows if str(r.get("text", "")).strip()]


def build_training_pipeline() -> Any:
    """Builds word (1-3) + char_wb (3-5) TF-IDF + Calibrated LogisticRegression."""
    from sklearn.calibration import CalibratedClassifierCV  # type: ignore
    from sklearn.feature_extraction.text import TfidfVectorizer  # type: ignore
    from sklearn.linear_model import LogisticRegression  # type: ignore
    from sklearn.pipeline import FeatureUnion, Pipeline  # type: ignore

    features = FeatureUnion(
        [
            (
                "word_tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 3),
                    lowercase=True,
                    sublinear_tf=True,
                    min_df=1,
                    token_pattern=r"(?u)\b[\w\-./:]+\b",
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    lowercase=True,
                    sublinear_tf=True,
                    min_df=1,
                ),
            ),
        ]
    )
    base_lr = LogisticRegression(
        C=3.0,
        max_iter=1500,
        class_weight="balanced",
        random_state=42,
    )
    clf = CalibratedClassifierCV(base_lr, method="sigmoid", cv=3)
    return Pipeline([("features", features), ("classifier", clf)])


def _extract_global_learned_features(
    pipeline: Any, top_k: int = 8
) -> Dict[str, List[Dict[str, Any]]]:
    try:
        import numpy as np  # type: ignore

        features = pipeline.named_steps["features"]
        clf = pipeline.named_steps["classifier"]
        word_vec = features.transformer_list[0][1]
        word_names = word_vec.get_feature_names_out()

        if hasattr(clf, "calibrated_classifiers_") and clf.calibrated_classifiers_:
            coefs_list = [
                cc.estimator.coef_[0][: len(word_names)]
                for cc in clf.calibrated_classifiers_
                if hasattr(cc.estimator, "coef_")
            ]
            if not coefs_list:
                return {"fake_tokens": [], "real_tokens": []}
            word_coefs = np.mean(coefs_list, axis=0)
        elif hasattr(clf, "coef_"):
            word_coefs = clf.coef_[0][: len(word_names)]
        else:
            return {"fake_tokens": [], "real_tokens": []}

        top_pos_idx = np.argsort(word_coefs)[::-1]
        top_neg_idx = np.argsort(word_coefs)

        fake_tokens: List[Dict[str, Any]] = []
        for idx in top_pos_idx:
            tok = str(word_names[idx]).strip()
            w = float(word_coefs[idx])
            if len(tok) >= 2 and w > 0:
                fake_tokens.append({"token": tok, "weight": round(w, 3)})
            if len(fake_tokens) >= top_k:
                break

        real_tokens: List[Dict[str, Any]] = []
        for idx in top_neg_idx:
            tok = str(word_names[idx]).strip()
            w = float(word_coefs[idx])
            if len(tok) >= 2 and w < 0:
                real_tokens.append({"token": tok, "weight": round(abs(w), 3)})
            if len(real_tokens) >= top_k:
                break

        return {"fake_tokens": fake_tokens, "real_tokens": real_tokens}
    except Exception:
        return {"fake_tokens": [], "real_tokens": []}


def _collect_recent_samples(
    rows: List[Dict[str, Any]], limit: int = 6
) -> List[Dict[str, Any]]:
    user_rows = [
        r for r in reversed(rows) if str(r.get("source", "seed")) == "user_feedback"
    ]
    seed_rows = [
        r for r in reversed(rows) if str(r.get("source", "seed")) != "user_feedback"
    ]
    picked = (user_rows + seed_rows)[:limit]
    return [
        {
            "text": str(r.get("text", "")).strip(),
            "label": _normalize_label(r.get("label")),
            "trap_type": str(
                r.get("trap_type") or r.get("category") or "unknown"
            ),
            "source": str(r.get("source") or "seed"),
        }
        for r in picked
    ]


def train_and_save_model() -> Dict[str, Any]:
    """Trains strictly on call_training_dataset.json and saves model + metrics."""
    import joblib  # type: ignore
    from sklearn.metrics import (  # type: ignore
        accuracy_score,
        f1_score,
        precision_score,
        recall_score,
    )
    from sklearn.model_selection import StratifiedKFold, cross_val_predict  # type: ignore

    rows = _load_dataset_rows()
    if len(rows) < 10:
        raise ValueError(
            "Need at least 10 labeled samples in call_training_dataset.json."
        )

    texts = [" ".join(str(r["text"]).split()) for r in rows]
    labels = [_normalize_label(r["label"]) for r in rows]
    trap_types = [
        str(
            r.get("trap_type")
            or (
                "genuine_casual_call"
                if lbl == 0
                else "payment_fee_demand"
            )
        )
        for r, lbl in zip(rows, labels)
    ]
    user_trained_samples = sum(
        1 for r in rows if str(r.get("source", "seed")) == "user_feedback"
    )
    fake_samples = sum(labels)
    real_samples = len(labels) - fake_samples

    sample_weights = [
        4.0 if str(r.get("source", "seed")) == "user_feedback" else 1.0
        for r in rows
    ]
    user_feedback_map: Dict[str, Dict[str, Any]] = {
        texts[i].lower(): {"label": labels[i], "trap_type": trap_types[i]}
        for i, r in enumerate(rows)
        if str(r.get("source", "seed")) == "user_feedback"
    }

    seed_indices = [
        i for i, r in enumerate(rows) if str(r.get("source", "seed")) != "user_feedback"
    ]
    eval_texts = [texts[i] for i in seed_indices] if len(seed_indices) >= 10 else texts
    eval_labels = [labels[i] for i in seed_indices] if len(seed_indices) >= 10 else labels
    eval_fake = sum(eval_labels)
    eval_real = len(eval_labels) - eval_fake

    pipeline = build_training_pipeline()
    n_splits = min(5, eval_fake, eval_real)
    if n_splits >= 3:
        cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
        oof_preds = cross_val_predict(pipeline, eval_texts, eval_labels, cv=cv)
        accuracy = round(float(accuracy_score(eval_labels, oof_preds)), 4)
        precision = round(float(precision_score(eval_labels, oof_preds, zero_division=0)), 4)
        recall = round(float(recall_score(eval_labels, oof_preds, zero_division=0)), 4)
        f1 = round(float(f1_score(eval_labels, oof_preds, zero_division=0)), 4)
        eval_split = "stratified_kfold_seed_only"
    else:
        pipeline.fit(texts, labels, classifier__sample_weight=sample_weights)
        fit_preds = pipeline.predict(eval_texts)
        accuracy = round(float(accuracy_score(eval_labels, fit_preds)), 4)
        precision = round(float(precision_score(eval_labels, fit_preds, zero_division=0)), 4)
        recall = round(float(recall_score(eval_labels, fit_preds, zero_division=0)), 4)
        f1 = round(float(f1_score(eval_labels, fit_preds, zero_division=0)), 4)
        eval_split = "train_fit_small_dataset"

    pipeline.fit(texts, labels, classifier__sample_weight=sample_weights)

    features_step = pipeline.named_steps["features"]
    fake_indices = [i for i, lbl in enumerate(labels) if lbl == 1]
    real_indices = [i for i, lbl in enumerate(labels) if lbl == 0]

    fake_archetype_texts = [texts[i] for i in fake_indices]
    fake_trap_labels = [trap_types[i] for i in fake_indices]
    fake_archetype_matrix = (
        features_step.transform(fake_archetype_texts) if fake_archetype_texts else None
    )

    real_archetype_texts = [texts[i] for i in real_indices]
    real_trap_labels = [trap_types[i] for i in real_indices]
    real_archetype_matrix = (
        features_step.transform(real_archetype_texts) if real_archetype_texts else None
    )

    top_learned_features = _extract_global_learned_features(pipeline, top_k=8)
    recent_trained_samples = _collect_recent_samples(rows, limit=6)

    metrics: Dict[str, Any] = {
        "model_version": "call-ml-v3",
        "ml_model_mode": "featureunion-tfidf-calibrated-logreg+intent-escalation",
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "total_samples": len(rows),
        "sample_count": len(rows),
        "fake_samples": fake_samples,
        "real_samples": real_samples,
        "fake_count": fake_samples,
        "real_count": real_samples,
        "user_trained_samples": user_trained_samples,
        "cv_accuracy": accuracy,
        "eval_split": eval_split,
        "eval_sample_count": len(eval_labels),
        "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "top_learned_features": top_learned_features,
        "recent_trained_samples": recent_trained_samples,
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    artifact = {
        "pipeline": pipeline,
        "fake_trap_labels": fake_trap_labels,
        "fake_archetype_matrix": fake_archetype_matrix,
        "real_trap_labels": real_trap_labels,
        "real_archetype_matrix": real_archetype_matrix,
        "user_feedback_map": user_feedback_map,
        "metrics": metrics,
    }
    joblib.dump(artifact, MODEL_PATH)
    with METRICS_PATH.open("w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2, ensure_ascii=False)

    return metrics


def _compute_rule_risk_score(
    intent_info: Dict[str, Any],
    context_insufficient: bool,
) -> float:
    """Computes a continuous, signal-differentiated rule risk score in [0.0, 0.98]."""
    triggers = intent_info.get("escalation_triggers", [])
    if not triggers:
        if context_insufficient:
            return 0.42
        return 0.0

    weights = {
        "authority_impersonation_coercion": 0.42,
        "upi_pin_qr_trap": 0.38,
        "remote_access_request": 0.38,
        "otp_credential_request": 0.36,
        "upfront_fee": 0.35,
        "task_group_referral": 0.34,
        "direct_offer_no_interview": 0.30,
        "artificial_urgency": 0.18,
    }
    seen_kinds = set()
    total = 0.0
    has_high = False
    for trig in triggers:
        kind = trig["kind"]
        if kind in seen_kinds:
            continue
        seen_kinds.add(kind)
        if trig.get("severity") == "high":
            has_high = True
        total += weights.get(kind, 0.25)

    base = 0.40 if has_high else 0.30
    return round(min(0.98, base + total * 0.68), 4)


def _build_why_fake_and_actions(
    clean_text: str,
    verdict: str,
    trap_type: str,
    learned_signals: List[str],
    intent_info: Optional[Dict[str, Any]] = None,
    evidence: Optional[Dict[str, Dict[str, Any]]] = None,
    trap_check_questions: Optional[List[Dict[str, str]]] = None,
) -> Tuple[List[str], List[str], List[str]]:
    """Builds strictly evidence-grounded reasons, verification questions, and end actions."""
    clauses = [
        c.strip()
        for c in re.split(r"(?<=[.!?])\s+|\n+|;", clean_text)
        if c.strip()
    ]
    info = intent_info or _analyze_intent_and_escalation(clean_text)
    escalation_triggers = info.get("escalation_triggers", [])
    trigger_kinds = {t["kind"] for t in escalation_triggers}

    why_fake: List[str] = []

    if verdict == "NEEDS_CONTEXT":
        why_fake.append(
            "Insufficient verifiable details in the transcript to confirm either a genuine organization call or an active scam demand."
        )
        why_fake.append(
            "No official corporate email domain, interview schedule/venue, or explicit fee/OTP/QR request was stated — verify independently before responding."
        )
    elif verdict in {"FAKE_CALL", "SUSPICIOUS"}:
        for trig in escalation_triggers[:3]:
            ev_quotes = trig.get("evidence") or []
            if ev_quotes:
                q = ev_quotes[0]
                snippet = q if len(q) <= 140 else f"{q[:137]}..."
                why_fake.append(f"{trig['label']}: \"{snippet}\"")
            else:
                why_fake.append(f"{trig['label']}.")

        if not why_fake:
            why_fake.append(
                "Language patterns closely resemble previously observed scam calls, though no single explicit fee/OTP/QR demand was matched."
            )
    else:
        why_fake.append(
            TRAP_EXPLANATIONS.get(
                trap_type,
                "Conversation matches routine legitimate communication with no coercive or financial demands.",
            )
        )
        negated = info.get("negated_clauses", [])
        if negated:
            why_fake.append(f"Explicitly confirms no sensitive/payment ask: \"{negated[0]}\"")

    if verdict != "NEEDS_CONTEXT" and verdict != "REAL_CALL" and len(why_fake) < 3:
        non_evidence_terms = {
            "hello", "okay", "ok", "yeah", "yes", "hi", "uh", "um", "so", "the", "and", "you",
            "will", "will be", "be", "is", "are", "was", "were", "have", "has", "had", "can",
            "would", "should", "for", "from", "with", "this", "that", "your", "our", "we", "in",
            "to", "of", "on", "at", "by", "or", "as", "internship", "application", "application id",
            "recruitment", "portal", "careers", "careers portal", "recruitment portal", "candidate",
            "profile", "resume", "interview", "hr", "company", "email", "official", "result",
            "role", "position", "job", "offer", "calling", "contacting", "software", "engineering",
            "update", "upload", "final", "today", "please", "thank",
        }
        substantive_signals = []
        for s in learned_signals:
            sl = s.lower().strip()
            if len(sl) < 3 or sl in non_evidence_terms:
                continue
            words_in_tok = sl.split()
            if all(w in non_evidence_terms for w in words_in_tok):
                continue
            substantive_signals.append(s)

        seen_snippets = {w.lower() for w in why_fake}
        for clause in clauses:
            if len(clause.split()) < 4:
                continue
            c_low = _strip_negated_safety_phrases(clause).lower()
            hits = [sig for sig in substantive_signals if re.search(rf"\b{re.escape(sig.lower())}\b", c_low)]
            if hits:
                snippet = clause if len(clause) <= 140 else f"{clause[:137]}..."
                if any(snippet.lower() in s for s in seen_snippets):
                    continue
                seen_snippets.add(snippet.lower())
                why_fake.append(f"Transcript evidence ({', '.join(hits[:3])}): \"{snippet}\"")
            if len(why_fake) >= 4:
                break

    if trap_check_questions is None:
        trap_check_questions = _build_trap_check_questions(clean_text, verdict, trap_type, info)
    unique_questions = [q["question"] for q in trap_check_questions if q.get("question")]

    if verdict == "NEEDS_CONTEXT":
        end_actions = [
            "Do not share personal documents, fees, or OTPs until the caller provides an official corporate email or verifiable job/reference ID.",
            "Look up the company or organization via its official website/careers portal independently before calling back.",
        ]
    elif verdict == "FAKE_CALL":
        end_actions = ["Hang up immediately and block the caller number."]
        specific_blocks: List[str] = []
        if "upfront_fee" in trigger_kinds:
            specific_blocks.append("Do NOT pay any registration, security deposit, or slot-booking fee.")
        if "otp_credential_request" in trigger_kinds or "upi_pin_qr_trap" in trigger_kinds:
            specific_blocks.append("Do NOT share OTPs, UPI PINs, or scan any QR code.")
        if "remote_access_request" in trigger_kinds:
            specific_blocks.append("Do NOT install AnyDesk, TeamViewer, or screen-sharing apps.")
        if "task_group_referral" in trigger_kinds:
            specific_blocks.append("Do NOT join unverified WhatsApp/Telegram task groups or add contacts.")
        if "authority_impersonation_coercion" in trigger_kinds:
            specific_blocks.append("Do NOT stay on video interrogation calls — Indian law enforcement never conducts 'Digital Arrests'.")
        if not specific_blocks:
            specific_blocks.append("Do NOT send money, share OTPs/PINs, or follow unverified instructions.")
        end_actions.extend(specific_blocks[:2])
        end_actions.append(
            "Save this recording to the KavachNet Evidence Vault; dial 1930 or report at cybercrime.gov.in if any money or data was shared."
        )
    elif verdict == "SUSPICIOUS":
        end_actions = [
            "Pause after ending the call — do not transfer money, share OTPs, or click sent links.",
            "Independently verify the organization using its official website, careers portal, or published helpline.",
            "Save the transcript in Evidence Vault if any pressure or follow-up demands continue.",
        ]
    else:
        end_actions = [
            "Call appears genuine — proceed normally while still never sharing OTPs or UPI PINs.",
            "Confirm scheduled timings, application ID updates, or corporate email invites through official channels.",
        ]

    clean_actions = [a.strip() for a in end_actions if a and a.strip()]
    return [w for w in why_fake[:4] if w.strip()], unique_questions, clean_actions


class CallAuthenticityClassifier:
    """Pure data-driven ML classifier for call_matter (FAKE_CALL vs REAL_CALL) with intent/escalation separation."""

    def __init__(self, model_path: Path = MODEL_PATH) -> None:
        self.model_path = model_path
        self.pipeline: Any = None
        self.fake_trap_labels: List[str] = []
        self.fake_archetype_matrix: Any = None
        self.real_trap_labels: List[str] = []
        self.real_archetype_matrix: Any = None
        self.user_feedback_map: Dict[str, Dict[str, Any]] = {}
        self.stats: Dict[str, Any] = {}
        self._load_or_train()

    def _load_or_train(self) -> None:
        import joblib  # type: ignore

        needs_train = not self.model_path.exists()
        if not needs_train:
            try:
                artifact = joblib.load(self.model_path)
                if not isinstance(artifact, dict) or "fake_archetype_matrix" not in artifact:
                    needs_train = True
            except Exception:
                needs_train = True

        if needs_train:
            logger.info("Training call_verdict_model v3 on call_training_dataset.json.")
            train_and_save_model()

        artifact = joblib.load(self.model_path)
        self.pipeline = artifact["pipeline"]
        self.fake_trap_labels = list(artifact.get("fake_trap_labels", []))
        self.fake_archetype_matrix = artifact.get("fake_archetype_matrix")
        self.real_trap_labels = list(artifact.get("real_trap_labels", []))
        self.real_archetype_matrix = artifact.get("real_archetype_matrix")
        self.user_feedback_map = dict(artifact.get("user_feedback_map", {}))
        self.stats = dict(artifact.get("metrics", {}))

        if not self.stats and METRICS_PATH.exists():
            with METRICS_PATH.open("r", encoding="utf-8") as f:
                self.stats = json.load(f)

    def reload(self) -> None:
        self.pipeline = None
        self.fake_trap_labels = []
        self.fake_archetype_matrix = None
        self.real_trap_labels = []
        self.real_archetype_matrix = None
        self.user_feedback_map = {}
        self.stats = {}
        self._load_or_train()

    def get_stats(self) -> Dict[str, Any]:
        if not self.stats and METRICS_PATH.exists():
            with METRICS_PATH.open("r", encoding="utf-8") as f:
                self.stats = json.load(f)
        out = dict(self.stats)
        if "top_learned_features" not in out and self.pipeline is not None:
            out["top_learned_features"] = _extract_global_learned_features(
                self.pipeline, top_k=8
            )
        if "recent_trained_samples" not in out:
            out["recent_trained_samples"] = _collect_recent_samples(
                _load_dataset_rows(), limit=6
            )
        return out

    def detect_trap_type(
        self, text: str, fake_probability: Optional[float] = None
    ) -> str:
        """Selects trap_type via cosine similarity to dataset archetypes."""
        is_fake = fake_probability is None or fake_probability >= 0.38
        matrix = self.fake_archetype_matrix if is_fake else self.real_archetype_matrix
        labels = self.fake_trap_labels if is_fake else self.real_trap_labels
        default_trap = "payment_fee_demand" if is_fake else "genuine_casual_call"

        if matrix is None or not labels or self.pipeline is None:
            return default_trap

        from sklearn.metrics.pairwise import cosine_similarity  # type: ignore

        vec = self.pipeline.named_steps["features"].transform([text])
        sims = cosine_similarity(vec, matrix)[0]

        grouped: Dict[str, List[float]] = {}
        for sim_val, t_label in zip(sims, labels):
            grouped.setdefault(t_label, []).append(float(sim_val))

        best_trap = default_trap
        best_score = -1.0
        for t_label, vals in grouped.items():
            vals.sort(reverse=True)
            top_avg = sum(vals[:3]) / float(min(3, len(vals)))
            if top_avg > best_score:
                best_score = top_avg
                best_trap = t_label
        return best_trap

    def _extract_learned_signals(
        self, text: str, fake_prob: float, limit: int = 8
    ) -> List[str]:
        try:
            import numpy as np  # type: ignore

            features = self.pipeline.named_steps["features"]
            clf = self.pipeline.named_steps["classifier"]
            word_vec = features.transformer_list[0][1]
            char_vec = features.transformer_list[1][1]
            word_names = word_vec.get_feature_names_out()
            char_names = char_vec.get_feature_names_out()

            if hasattr(clf, "calibrated_classifiers_") and clf.calibrated_classifiers_:
                coefs_list = [
                    cc.estimator.coef_[0]
                    for cc in clf.calibrated_classifiers_
                    if hasattr(cc.estimator, "coef_")
                ]
                if not coefs_list:
                    return []
                full_coefs = np.mean(coefs_list, axis=0)
            elif hasattr(clf, "coef_"):
                full_coefs = clf.coef_[0]
            else:
                return []

            n_word = len(word_names)
            word_coefs = full_coefs[:n_word]
            w_x = word_vec.transform([text])

            non_evidence = {
                "the", "and", "or", "to", "of", "in", "on", "at", "for", "from", "with", "by",
                "we", "you", "your", "our", "this", "that", "will", "will be", "be", "is", "are",
                "was", "were", "have", "has", "had", "can", "would", "should", "hello", "hi",
                "internship", "application", "application id", "recruitment", "portal", "careers",
                "candidate", "profile", "resume", "interview", "hr", "company", "email", "official",
                "result", "role", "position", "job", "offer", "calling", "contacting",
            }
            scored: List[Tuple[float, str]] = []
            for idx in w_x.nonzero()[1]:
                weight = float(w_x[0, idx] * word_coefs[idx])
                tok = str(word_names[idx]).strip()
                tok_l = tok.lower()
                if len(tok) < 3 or tok_l in non_evidence or all(w in non_evidence for w in tok_l.split()):
                    continue
                if fake_prob >= 0.38 and weight > 0:
                    scored.append((weight, tok))
                elif fake_prob < 0.38 and weight < 0:
                    scored.append((-weight, tok))

            scored.sort(key=lambda item: item[0], reverse=True)
            seen = set()
            signals: List[str] = []
            for _, tok in scored:
                if tok not in seen:
                    seen.add(tok)
                    signals.append(tok)
                if len(signals) >= limit:
                    break
            return signals
        except Exception:
            return []

    def predict_call_authenticity(self, transcript_or_matter: str) -> Dict[str, Any]:
        clean = " ".join((transcript_or_matter or "").split())
        if not clean or clean.lower() in {
            "no speech detected in media",
            "no speech matter detected in media",
        }:
            return {
                "verdict": "UNABLE_TO_VERIFY",
                "ml_verdict": "UNABLE_TO_VERIFY",
                "call_category": "Unverified Media (No Speech)",
                "fake_probability": None,
                "ml_fake_probability": None,
                "model_confidence": None,
                "rule_risk_score": 0.0,
                "context_sufficiency": "NO_SPEECH",
                "calibration_note": "No spoken transcript detected; probability was not computed.",
                "detected_trap_type": "no_speech_detected",
                "evidence": {},
                "authentic_signals": [],
                "call_progression": [],
                "why_fake": [
                    "No spoken call matter detected in uploaded media — KavachNet will not fabricate a Real/Fake verdict without speech."
                ],
                "top_learned_signals": [],
                "top_signals": [],
                "trap_check_questions": [],
                "questions_to_ask": [],
                "end_of_call_actions": [
                    "Upload a recording with clear audible speech or paste the spoken call matter below."
                ],
                "ml_model_mode": "skipped-no-speech",
                "metrics": self.get_stats(),
            }

        probs = self.pipeline.predict_proba([clean])[0]
        raw_fake_prob = round(min(0.9999, max(0.0, float(probs[1]))), 4)
        intent_info = _analyze_intent_and_escalation(clean)
        escalation_triggers = intent_info["escalation_triggers"]
        recruitment_signals = intent_info["recruitment_signals"]
        service_signals = intent_info["service_signals"]
        casual_signals = intent_info["casual_signals"]
        lower_clean = clean.lower()
        word_count = len(clean.split())

        has_vague_outreach = any(
            k in lower_clean
            for k in (
                "urgent opening",
                "call me back",
                "call back",
                "discuss details",
                "confirm your details",
                "verify your details",
                "job opening",
                "vacancy",
            )
        )
        has_clear_safe_context = (
            len(recruitment_signals) >= 2
            or len(service_signals) >= 1
            or len(casual_signals) >= 1
            or (
                len(recruitment_signals) == 1
                and not has_vague_outreach
                and word_count >= 16
                and raw_fake_prob < 0.38
            )
        )

        user_override = self.user_feedback_map.get(clean.lower())
        context_insufficient = (
            user_override is None
            and len(escalation_triggers) == 0
            and not has_clear_safe_context
            and (has_vague_outreach or word_count < 22 or 0.22 <= raw_fake_prob < 0.65)
        )

        rule_risk_score = _compute_rule_risk_score(intent_info, context_insufficient)
        evidence = _build_structured_evidence(clean, intent_info, context_insufficient)

        if user_override is not None:
            if int(user_override["label"]) == 1:
                fake_prob = round(max(raw_fake_prob, 0.88), 4)
            else:
                fake_prob = round(min(raw_fake_prob, 0.14), 4)
            verdict = _verdict_from_probability(fake_prob)
            context_sufficiency = "SUFFICIENT"
            calibration_note = "Calibrated with explicit user-feedback training override in memory."
        elif context_insufficient:
            fake_prob = round(min(0.62, max(0.32, 0.55 * raw_fake_prob + 0.45 * rule_risk_score)), 4)
            verdict = "NEEDS_CONTEXT"
            context_sufficiency = "INSUFFICIENT_CONTEXT"
            calibration_note = (
                "Insufficient verifiable context: neither clear official details nor explicit scam triggers were found."
            )
        else:
            context_sufficiency = "SUFFICIENT"
            high_triggers = [t for t in escalation_triggers if t["severity"] == "high"]
            med_triggers = [t for t in escalation_triggers if t["severity"] == "medium"]
            if high_triggers:
                effective_rule = max(rule_risk_score, 0.72)
                fake_prob = round(
                    min(0.9999, 0.30 * raw_fake_prob + 0.70 * effective_rule),
                    4,
                )
                calibration_note = (
                    "Hybrid score combining calibrated TF-IDF model confidence and verified transcript risk rules."
                )
            elif med_triggers:
                fake_prob = round(
                    min(0.64, max(0.42, 0.45 * raw_fake_prob + 0.55 * rule_risk_score)),
                    4,
                )
                calibration_note = (
                    "Moderate urgency/secrecy indicators fused with TF-IDF model confidence."
                )
            elif len(recruitment_signals) >= 2 or (
                len(recruitment_signals) == 1 and raw_fake_prob < 0.65
            ) or service_signals or casual_signals:
                cap = 0.16 if len(recruitment_signals) >= 3 else 0.24
                fake_prob = round(min(raw_fake_prob, cap), 4)
                calibration_note = (
                    "Standard recruitment/service intent verified with zero scam escalation triggers."
                )
            else:
                fake_prob = raw_fake_prob
                calibration_note = "Calibrated TF-IDF + Logistic Regression model score."
            verdict = _verdict_from_probability(fake_prob)

        if verdict == "NEEDS_CONTEXT":
            trap_type = "insufficient_context"
        else:
            trap_type = self.detect_trap_type(clean, fake_prob)
            if verdict != "REAL_CALL" and escalation_triggers:
                kinds = {t["kind"] for t in escalation_triggers}
                if "authority_impersonation_coercion" in kinds:
                    trap_type = "digital_arrest_impersonation"
                elif (
                    "otp_credential_request" in kinds
                    or "upi_pin_qr_trap" in kinds
                    or "remote_access_request" in kinds
                ):
                    trap_type = "kyc_otp_qr_trap"
                elif "upfront_fee" in kinds:
                    trap_type = "payment_fee_demand"
                elif "task_group_referral" in kinds or "direct_offer_no_interview" in kinds:
                    trap_type = "group_internship_trap"
            elif verdict == "REAL_CALL" and recruitment_signals:
                trap_type = "genuine_interview_call"

        if user_override is not None and user_override.get("trap_type"):
            trap_type = str(user_override["trap_type"])

        learned_signals = self._extract_learned_signals(clean, fake_prob)
        call_category = _resolve_call_category(verdict, trap_type, intent_info, clean)
        authentic_signals = _build_authentic_signals(verdict, trap_type, intent_info)
        call_progression = _build_call_progression(clean, verdict, trap_type, intent_info)
        trap_check_questions = _build_trap_check_questions(
            clean, verdict, trap_type, intent_info
        )
        why_fake, questions_to_ask, end_of_call_actions = _build_why_fake_and_actions(
            clean,
            verdict,
            trap_type,
            learned_signals,
            intent_info=intent_info,
            evidence=evidence,
            trap_check_questions=trap_check_questions,
        )

        return {
            "verdict": verdict,
            "ml_verdict": verdict,
            "call_category": call_category,
            "fake_probability": fake_prob,
            "ml_fake_probability": fake_prob,
            "model_confidence": raw_fake_prob,
            "rule_risk_score": rule_risk_score,
            "context_sufficiency": context_sufficiency,
            "calibration_note": calibration_note,
            "detected_trap_type": trap_type,
            "evidence": evidence,
            "authentic_signals": authentic_signals,
            "call_progression": call_progression,
            "why_fake": why_fake,
            "top_learned_signals": learned_signals,
            "top_signals": learned_signals,
            "trap_check_questions": trap_check_questions,
            "questions_to_ask": questions_to_ask,
            "end_of_call_actions": end_of_call_actions,
            "ml_model_mode": self.stats.get(
                "ml_model_mode", "featureunion-tfidf-calibrated-logreg+intent-escalation"
            ),
            "metrics": self.get_stats(),
        }


_SHARED_CLASSIFIER: CallAuthenticityClassifier | None = None


def get_shared_classifier() -> CallAuthenticityClassifier:
    global _SHARED_CLASSIFIER
    if _SHARED_CLASSIFIER is None:
        _SHARED_CLASSIFIER = CallAuthenticityClassifier()
    return _SHARED_CLASSIFIER


def predict_call_authenticity(transcript_or_matter: str) -> Dict[str, Any]:
    return get_shared_classifier().predict_call_authenticity(transcript_or_matter)


def train_model_from_dataset() -> Dict[str, Any]:
    metrics = train_and_save_model()
    get_shared_classifier().reload()
    return metrics


def train_call_feedback(
    text: str, label: Any, trap_type: Optional[str] = None
) -> Dict[str, Any]:
    clean_text = " ".join((text or "").split())
    if len(clean_text) < 4:
        raise ValueError("Call matter / transcript must be at least 4 characters to train.")

    numeric_label = _normalize_label(label)
    allowed_traps = FAKE_TRAP_TYPES + REAL_TRAP_TYPES
    if trap_type and trap_type.strip() in allowed_traps:
        resolved_trap = trap_type.strip()
    else:
        resolved_trap = get_shared_classifier().detect_trap_type(
            clean_text, fake_probability=0.95 if numeric_label == 1 else 0.05
        )

    rows = _load_dataset_rows()
    norm_key = clean_text.lower()
    sample_added = False
    sample_updated = False

    for row in rows:
        existing_key = " ".join(str(row.get("text", "")).split()).lower()
        if existing_key == norm_key:
            row["text"] = clean_text
            row["label"] = numeric_label
            row["trap_type"] = resolved_trap
            row["source"] = "user_feedback"
            sample_updated = True
            break

    if not sample_updated:
        rows.append(
            {
                "text": clean_text,
                "label": numeric_label,
                "trap_type": resolved_trap,
                "source": "user_feedback",
            }
        )
        sample_added = True

    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    with DATA_PATH.open("w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2, ensure_ascii=False)

    metrics = train_model_from_dataset()
    return {
        "status": "retrained",
        "sample_added": sample_added,
        "sample_updated": sample_updated,
        "label": numeric_label,
        "trap_type": resolved_trap,
        "trainable_payload": clean_text,
        "metrics": metrics,
    }


def add_feedback_and_retrain(text: str, label: str) -> Dict[str, Any]:
    res = train_call_feedback(text=text, label=label)
    out = dict(res["metrics"])
    out["feedback_label"] = "fake_call" if res["label"] == 1 else "real_call"
    out["added_new_sample"] = res["sample_added"]
    return out


def get_call_model_stats() -> Dict[str, Any]:
    return get_shared_classifier().get_stats()


def get_model_stats() -> Dict[str, Any]:
    return get_call_model_stats()
