"""NLP Scam & Semantic Threat Scoring Engine.

Uses Sentence-Transformers (all-MiniLM-L6-v2) when cached/available, with a
graceful fallback to TF-IDF character n-gram cosine similarity so first-run
or offline environments never crash. Calibrated to prevent false positives on
everyday conversations and standard informational banking alerts.
"""

from __future__ import annotations

import logging
import math
import os
import re
from collections import Counter
from typing import Any, Dict, List, Tuple

logger = logging.getLogger(__name__)

# Curated corpus of Indian cyber-scam templates across major fraud vectors
INDIAN_SCAM_CORPUS: List[Dict[str, str]] = [
    {
        "category": "Digital Arrest (CBI / Police / TRAI)",
        "text": (
            "TRAI and Mumbai Cyber Crime CBI notice: your mobile number and Aadhaar "
            "are linked to an illegal FedEx parcel containing narcotics and fake passports. "
            "A non-bailable arrest warrant is issued. Stay on Skype video call under "
            "digital arrest surveillance and do not inform family or disconnect."
        ),
    },
    {
        "category": "Digital Arrest Escrow Extortion",
        "text": (
            "I am Inspector calling from CBI Special Branch Delhi. Your bank account is "
            "flagged for money laundering PMLA case. Transfer verification amount to RBI "
            "Supreme Court escrow account immediately to clear your name and avoid arrest."
        ),
    },
    {
        "category": "Banking KYC / PAN Suspension",
        "text": (
            "Dear SBI YONO HDFC Axis customer, your bank account and netbanking will be "
            "blocked tonight at 11:59 PM due to incomplete PAN and KYC update. Click this "
            "link immediately to verify MPIN and OTP to avoid heavy penalty."
        ),
    },
    {
        "category": "Fake Parcel / Customs Detention",
        "text": (
            "India Post DHL FedEx customs alert: your international parcel is detained "
            "at Mumbai airport due to restricted items and unpaid customs duty. Pay clearance "
            "fee urgently via link or legal action will be initiated."
        ),
    },
    {
        "category": "Lottery / Refund / Cashback Bait",
        "text": (
            "Congratulations! Your mobile number won Rs 25,00,000 KBC lottery or tax refund "
            "cashback reward. Click to claim prize money and pay processing fee via "
            "UPI QR code or enter UPI PIN to receive instant credit."
        ),
    },
    {
        "category": "Instant Loan / Remote Access Hijack",
        "text": (
            "Instant personal loan approved with zero CIBIL check. Download AnyDesk or "
            "TeamViewer QuickSupport or install KYC verification APK and share 9-digit "
            "support code for instant bank disbursal."
        ),
    },
    {
        "category": "FAKE_JOB_INTERNSHIP_SCAM",
        "text": (
            "Congratulations! You are selected for Software / Data Analyst Internship with "
            "Rs 45,000 monthly stipend. Pay Rs 1,999 refundable registration fee, training fee, "
            "or laptop kit deposit via UPI within 2 hours to confirm offer letter and internship "
            "seat or your slot will be cancelled. Contact WhatsApp HR or Telegram task manager only."
        ),
    },
    {
        "category": "FAKE_JOB_INTERNSHIP_SCAM",
        "text": (
            "Work from home part-time job offer: earn Rs 5,000 daily doing simple Telegram tasks "
            "and video likes. Pay onboarding security deposit via UPI to unlock higher payout slabs."
        ),
    },
]

URGENCY_FEAR_PATTERNS: List[Tuple[str, float]] = [
    ("digital arrest", 0.34),
    ("non-bailable warrant", 0.28),
    ("arrest warrant", 0.26),
    ("warrant", 0.18),
    ("blocked tonight", 0.24),
    ("account will be blocked", 0.24),
    ("suspended", 0.18),
    ("immediately", 0.14),
    ("urgently", 0.14),
    ("within 30 minutes", 0.22),
    ("within 20 minutes", 0.22),
    ("11:59 pm", 0.16),
    ("do not disconnect", 0.25),
    ("do not tell anyone", 0.26),
    ("inform family", 0.18),
    ("legal action", 0.18),
    ("penalty", 0.16),
    ("narcotics", 0.22),
    ("money laundering", 0.24),
    ("police will arrest", 0.28),
    ("final notice", 0.18),
    ("pay within 2 hours", 0.24),
    ("pay within hours", 0.24),
    ("pay within 24 hours", 0.20),
    ("offer will expire", 0.22),
    ("slot will be cancelled", 0.24),
    ("seat will be cancelled", 0.24),
    ("internship seat will be cancelled", 0.24),
    ("confirm within", 0.16),
]

# Action / credential / remote-access / upfront-fee coercion triggers
ACTION_COERCION_PATTERNS: List[Tuple[str, float]] = [
    ("kyc update", 0.22),
    ("complete kyc", 0.22),
    ("kyc", 0.16),
    ("mpin", 0.26),
    ("upi pin", 0.26),
    ("share otp", 0.24),
    ("enter otp", 0.22),
    ("otp", 0.16),
    ("anydesk", 0.28),
    ("teamviewer", 0.26),
    ("quick support", 0.22),
    ("quicksupport", 0.22),
    (".apk", 0.24),
    ("escrow", 0.24),
    ("skype", 0.16),
    ("click immediately", 0.20),
    ("verify your netbanking", 0.22),
    ("scan qr to receive", 0.26),
    ("registration fee", 0.30),
    ("training fee", 0.30),
    ("onboarding fee", 0.30),
    ("security deposit", 0.28),
    ("refundable deposit", 0.28),
    ("laptop fee", 0.28),
    ("kit fee", 0.28),
    ("processing fee", 0.24),
    ("confirm offer letter", 0.24),
    ("internship seat", 0.20),
    ("pay via upi", 0.22),
    ("telegram task", 0.26),
    ("whatsapp hr", 0.20),
    ("earn daily", 0.20),
    ("bring friends", 0.22),
    ("refer friends", 0.22),
    ("first come first serve", 0.22),
    ("first-come-first-served", 0.22),
    ("whatsapp group", 0.16),
    ("telegram group", 0.18),
    ("join group", 0.14),
    ("part-time job", 0.18),
]


def build_call_guidance(
    text: str, category: str, risk_score: float
) -> Dict[str, Any]:
    """Builds claim-grounded verification questions, reality check, and end-of-call steps."""
    clean_text = " ".join((text or "").split())
    lower = clean_text.lower()

    if not clean_text or lower.startswith("audio file received") or lower == "no speech matter detected in media":
        return {
            "reality_check": (
                "No spoken call matter could be extracted from this media yet. "
                "KavachNet will not fabricate scam claims or mark it safe without real transcript content."
            ),
            "questions_to_ask": [],
            "end_of_call_actions": [
                "Paste or speak the actual call content to generate tailored verification questions.",
                "If this is an active unknown call, avoid paying fees, scanning QR codes, or sharing OTPs.",
            ],
        }

    questions: List[str] = []
    signals: List[str] = []

    has_group = any(k in lower for k in ("whatsapp group", "telegram group", "join group", "join our group", "group invite", "group link", "channel"))
    has_friends = any(k in lower for k in ("bring friends", "refer friends", "invite friends", "add your friends", "friends also", "bring your friend"))
    has_scarcity = any(k in lower for k in ("first come first", "first-come-first", "limited seats", "last chance", "only today", "seats filling", "hurry", "immediately", "within 10 minutes", "within 24 hours", "deadline"))
    has_fee = any(k in lower for k in ("registration fee", "training fee", "deposit", "security deposit", "processing fee", "pay ", "rs ", "rupees", "₹", "kit fee", "onboarding fee", "transfer"))
    has_job = category == "FAKE_JOB_INTERNSHIP_SCAM" or any(k in lower for k in ("internship", "job", "offer letter", "stipend", "salary", "placement", "part-time", "work from home", "hr ", "recruiter", "task"))
    has_link_apk = any(k in lower for k in ("http://", "https://", "bit.ly", "click the link", "open the link", "download", ".apk", "anydesk", "teamviewer", "quicksupport", "screen share"))
    has_authority = any(k in lower for k in ("digital arrest", "cbi", "police", "trai", "customs", "fedex", "cyber crime", "warrant", "fir", "narcotics", "rbi", "enforcement", "escrow", "arrest"))
    has_secrecy = any(k in lower for k in ("do not disconnect", "don't disconnect", "stay on video", "stay on call", "do not inform", "don't tell anyone", "keep confidential", "camera on"))
    has_qr_upi = any(k in lower for k in ("qr", "scan", "upi pin", "collect request", "cashback", "lottery", "prize", "refund"))
    has_otp_kyc = any(k in lower for k in ("otp", "kyc", "pan", "aadhaar", "aadhar", "cvv", "pin", "account blocked", "sim block", "disconnected"))

    if has_group:
        signals.append("informal group recruitment")
        questions.append(
            "You asked me to join an informal group — why is this not handled through an official portal or direct verified announcement?"
        )
    if has_friends:
        signals.append("peer referral / bring-friends pressure")
        questions.append(
            "Why are you asking me to bring or invite my friends? Does someone earn a referral payout or recruitment quota for adding contacts?"
        )
    if has_scarcity:
        signals.append("artificial urgency / limited-seat pressure")
        questions.append(
            "Why is there an urgent deadline or 'first-come-first-served' pressure right now instead of giving me time to verify?"
        )
    if has_fee:
        signals.append("upfront payment / fee / deposit demand")
        questions.append(
            "Why does this require any registration fee, deposit, or money transfer upfront? Legitimate opportunities never charge candidates."
        )
    if has_job and not has_fee and not has_group and not has_friends and not has_scarcity:
        # Genuine or ambiguous job talk: keep question focused only on what was said
        signals.append("employment/internship mention")
        questions.append(
            "Which registered organization is offering this role, and can you confirm the interview or offer via the company's official careers page?"
        )
    elif has_job and (has_group or has_friends or has_scarcity or has_fee):
        questions.append(
            "Can I independently verify this offer with my college placement cell or the company's verified careers portal before taking any action?"
        )
    if has_link_apk:
        signals.append("external link / app download / screen sharing")
        questions.append(
            "Why do you need me to click an unverified link, install an APK, or enable screen-sharing instead of letting me navigate via the official app?"
        )
    if has_authority:
        signals.append("police/agency/warrant impersonation")
        questions.append(
            "What is your exact officer badge ID, station landline number, and FIR/case number so I can verify directly at my local police station?"
        )
    if has_secrecy:
        signals.append("isolation / stay-on-call coercion")
        questions.append(
            "Why are you ordering me not to disconnect or tell my family? Lawful authorities never force secret phone or video custody."
        )
    if has_qr_upi:
        signals.append("QR scan / UPI PIN / prize claim")
        questions.append(
            "Why would I scan a QR code or enter my UPI PIN when money is supposed to be credited to me?"
        )
    if has_otp_kyc:
        signals.append("OTP / KYC / urgent account-block claim")
        questions.append(
            "Why are you asking for an OTP or urgent KYC verification over a call instead of asking me to check my official app or branch?"
        )

    # Deduplicate while preserving order, cap to 4 crisp claim-grounded questions
    seen_q = set()
    unique_questions: List[str] = []
    for q in questions:
        if q not in seen_q:
            seen_q.add(q)
            unique_questions.append(q)
        if len(unique_questions) >= 4:
            break

    if has_authority or has_secrecy:
        reality_check = (
            "Indian Police, CBI, TRAI, and Customs NEVER conduct 'Digital Arrests', demand secrecy, "
            "or ask for money over phone/video calls."
        )
        end_actions = [
            "Hang up immediately and call a trusted family member to break isolation.",
            "Verify independently through your local police station or cybercrime.gov.in — never redial the caller.",
            "Save the caller number, transcript, and media in the KavachNet Evidence Vault and dial 1930 if money was sent.",
        ]
    elif has_job and (has_group or has_friends or has_scarcity or has_fee):
        reality_check = (
            f"Detected {', '.join(signals)}. Genuine internships and employers do not rely on group-invite pressure, "
            "bringing friends, or upfront fees."
        )
        end_actions = [
            "Do NOT pay fees, click unverified links, or add friends to the group right after the call.",
            "Confirm independently on the official company careers website or through your college placement cell.",
            "Preserve the call recording and caller number in the KavachNet Evidence Vault; dial 1930 if any payment happened.",
        ]
    elif has_qr_upi or has_otp_kyc or has_link_apk or has_fee:
        reality_check = (
            f"Detected {', '.join(signals)}. Never enter UPI PINs, share OTPs, or install screen-sharing apps for any caller."
        )
        end_actions = [
            "Decline any pending UPI Collect requests or unfamiliar links immediately after hanging up.",
            "Check your bank balance directly in your official banking app rather than trusting caller claims.",
            "Seal the call transcript and caller details in the Evidence Vault and dial 1930 if any debit occurred.",
        ]
    elif risk_score < 35 and not unique_questions:
        reality_check = (
            "No coercive scam triggers, fee demands, or impersonation claims detected in this call matter."
        )
        end_actions = [
            "Proceed normally while still keeping OTPs, UPI PINs, and passwords private.",
            "If the caller later asks for money, QR scans, or secrecy, re-scan immediately or dial 1930.",
        ]
    else:
        reality_check = (
            f"Reviewing call claims ({', '.join(signals) if signals else 'general caller verification'}). "
            "Verify independently before taking any financial or group action."
        )
        end_actions = [
            "Pause before acting on any deadline or link mentioned in the call.",
            "Verify the caller's organization through its official published number or portal.",
            "Save suspicious call transcripts to the Evidence Vault if details feel inconsistent.",
        ]

    return {
        "reality_check": reality_check,
        "questions_to_ask": unique_questions,
        "end_of_call_actions": end_actions,
    }

# Authority & financial institution tokens
AUTHORITY_PATTERNS: List[Tuple[str, float]] = [
    ("cbi", 0.24),
    ("trai", 0.24),
    ("mumbai cyber crime", 0.28),
    ("cyber crime", 0.18),
    ("supreme court", 0.24),
    ("enforcement directorate", 0.24),
    ("inspector", 0.20),
    ("rbi", 0.18),
    ("customs", 0.18),
    ("fedex", 0.16),
    ("india post", 0.14),
    ("indiapost", 0.14),
    ("epfo", 0.14),
    ("sbi yono", 0.18),
    ("sbi", 0.12),
    ("hdfc", 0.12),
    ("icici", 0.12),
    ("axis", 0.12),
    ("aadhaar", 0.12),
]

# Informational / defensive phrases common in real Indian bank SMS alerts
BENIGN_BANK_DISCLAIMER_REGEX = re.compile(
    r"(?:never\s+asks?\s+for\s+otp|do\s+not\s+share\s+(?:your\s+)?otp|credited\s+with\s+(?:rs|inr|₹)|available\s+bal|avl\s+bal|thank\s+you\s+for\s+banking)",
    re.IGNORECASE,
)


def _pure_python_char_cosine(a: str, b: str, n: int = 4) -> float:
    """Zero-dependency fallback character n-gram cosine similarity."""

    def ngrams(s: str) -> Counter:
        cleaned = f" {re.sub(r'\\s+', ' ', s.lower().strip())} "
        if len(cleaned) < n:
            return Counter([cleaned])
        return Counter(cleaned[i : i + n] for i in range(len(cleaned) - n + 1))

    va = ngrams(a)
    vb = ngrams(b)
    if not va or not vb:
        return 0.0
    common = set(va.keys()) & set(vb.keys())
    dot = sum(va[k] * vb[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in va.values()))
    norm_b = math.sqrt(sum(v * v for v in vb.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class NlpScamEngine:
    """Evaluates SMS/WhatsApp/call text using Sentence-Transformers with TF-IDF fallback."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2") -> None:
        self.model_name = model_name
        self.backend_mode = "uninitialized"
        self._st_model: Any = None
        self._corpus_embeddings: Any = None
        self._tfidf_vectorizer: Any = None
        self._tfidf_matrix: Any = None

        self._initialize_models()

    def _initialize_models(self) -> None:
        corpus_texts = [item["text"] for item in INDIAN_SCAM_CORPUS]

        try:
            from sentence_transformers import SentenceTransformer  # type: ignore

            allow_download = os.getenv("KAVACHNET_DOWNLOAD_MODELS", "0") == "1"
            try:
                model = SentenceTransformer(self.model_name, local_files_only=True)
            except Exception:
                if allow_download:
                    model = SentenceTransformer(self.model_name)
                else:
                    raise

            self._st_model = model
            self._corpus_embeddings = model.encode(
                corpus_texts, normalize_embeddings=True
            )
            self.backend_mode = f"sentence-transformers:{self.model_name}"
            return
        except Exception as exc:
            logger.info(
                "SentenceTransformer unavailable offline, using TF-IDF fallback: %s",
                exc,
            )

        try:
            from sklearn.feature_extraction.text import TfidfVectorizer  # type: ignore

            vectorizer = TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                lowercase=True,
                sublinear_tf=True,
            )
            self._tfidf_matrix = vectorizer.fit_transform(corpus_texts)
            self._tfidf_vectorizer = vectorizer
            self.backend_mode = "tfidf-char-ngram-fallback"
            return
        except Exception as exc:
            logger.info(
                "scikit-learn unavailable, using pure-Python n-gram cosine: %s",
                exc,
            )

        self.backend_mode = "python-ngram-fallback"

    def _compute_semantic_similarity(self, message: str) -> Tuple[float, str]:
        if not message.strip():
            return 0.0, "Benign Communication"

        if self._st_model is not None and self._corpus_embeddings is not None:
            import numpy as np  # type: ignore

            query_emb = self._st_model.encode(
                [message], normalize_embeddings=True
            )[0]
            sims = np.dot(self._corpus_embeddings, query_emb)
            top_indices = np.argsort(sims)[::-1][:2]
            max_sim = float(sims[top_indices[0]])
            top2_avg = float(np.mean(sims[top_indices]))
            blended = max(0.0, min(1.0, 0.7 * max_sim + 0.3 * top2_avg))
            best_cat = INDIAN_SCAM_CORPUS[int(top_indices[0])]["category"]
            return round(blended, 4), best_cat

        if self._tfidf_vectorizer is not None and self._tfidf_matrix is not None:
            from sklearn.metrics.pairwise import cosine_similarity  # type: ignore

            q_vec = self._tfidf_vectorizer.transform([message])
            sims = cosine_similarity(q_vec, self._tfidf_matrix)[0]
            best_idx = int(sims.argmax())
            raw = float(sims[best_idx])
            # Subtract character n-gram baseline noise so benign text stays low
            calibrated = max(0.0, min(1.0, (raw - 0.14) * 1.65))
            return round(calibrated, 4), INDIAN_SCAM_CORPUS[best_idx]["category"]

        scores = [
            (_pure_python_char_cosine(message, item["text"]), item["category"])
            for item in INDIAN_SCAM_CORPUS
        ]
        best_score, best_cat = max(scores, key=lambda x: x[0])
        calibrated = max(0.0, min(1.0, (best_score - 0.14) * 1.65))
        return round(calibrated, 4), best_cat

    @staticmethod
    def _match_patterns(
        message: str, patterns: List[Tuple[str, float]]
    ) -> Tuple[float, List[str]]:
        score = 0.0
        matched: List[str] = []
        for phrase, weight in patterns:
            escaped = re.escape(phrase)
            pattern = (
                rf"\b{escaped}\b"
                if len(phrase) <= 4 and phrase.isalpha()
                else escaped
            )
            m = re.search(pattern, message, flags=re.IGNORECASE)
            if m:
                score += weight
                matched.append(m.group(0))
        return min(1.0, round(score, 4)), matched

    def analyze_text(self, message: str) -> Dict[str, Any]:
        clean = message.strip()
        if not clean:
            return {
                "semantic_similarity": 0.0,
                "urgency_score": 0.0,
                "impersonation_score": 0.0,
                "matched_triggers": [],
                "detected_category": "No Text Supplied",
                "nlp_risk_score": 0.0,
                "engine_mode": self.backend_mode,
                "reality_check": "Supply a message or call line to generate verification guidance.",
                "questions_to_ask": [],
                "end_of_call_actions": [],
            }

        semantic_sim, best_category = self._compute_semantic_similarity(clean)
        urgency_score, urgency_hits = self._match_patterns(
            clean, URGENCY_FEAR_PATTERNS
        )
        coercion_score, coercion_hits = self._match_patterns(
            clean, ACTION_COERCION_PATTERNS
        )
        raw_authority_score, authority_hits = self._match_patterns(
            clean, AUTHORITY_PATTERNS
        )

        # Avoid flagging standard defensive bank disclaimers ("never asks for OTP") as OTP theft
        has_benign_disclaimer = bool(BENIGN_BANK_DISCLAIMER_REGEX.search(clean))
        if has_benign_disclaimer and urgency_score == 0.0:
            coercion_hits = [
                h for h in coercion_hits if h.lower() != "otp"
            ]
            coercion_score = max(0.0, coercion_score - 0.16)

        has_threat_or_action = (
            urgency_score >= 0.14 or coercion_score >= 0.16
        )

        # Require threat/urgency/action signals alongside authority or semantic similarity
        if not has_threat_or_action:
            urgency_score = min(0.15, urgency_score)
            impersonation_score = min(0.18, round(raw_authority_score * 0.6, 4))
            weighted = 0.25 * semantic_sim + 0.15 * impersonation_score
            nlp_risk_score = round(min(18.0, max(2.0, weighted * 60.0)), 1)
            matched_triggers: List[str] = []
            if re.search(
                r"\b(?:interview|campus placement|internship|offer letter|shortlisted)\b",
                clean,
                flags=re.IGNORECASE,
            ):
                best_category = "Legitimate Recruitment / Campus Update"
            else:
                best_category = (
                    "Informational Bank / Service Notice"
                    if authority_hits or has_benign_disclaimer
                    else "Benign Communication"
                )
        else:
            impersonation_score = min(
                1.0, round(raw_authority_score + 0.35 * coercion_score, 4)
            )
            seen = set()
            matched_triggers = []
            for hit in urgency_hits + coercion_hits + authority_hits:
                low = hit.lower()
                if low not in seen:
                    seen.add(low)
                    matched_triggers.append(hit)

            weighted = (
                0.38 * semantic_sim
                + 0.32 * urgency_score
                + 0.30 * impersonation_score
            )
            if urgency_score >= 0.35 and (
                impersonation_score >= 0.35 or coercion_score >= 0.22
            ):
                boost = 0.28 if coercion_score >= 0.45 else 0.16
                weighted = min(1.0, weighted + boost)
            elif coercion_score >= 0.45 and (
                urgency_score >= 0.18 or semantic_sim >= 0.65
            ):
                weighted = min(1.0, weighted + 0.32)

            nlp_risk_score = round(min(99.0, max(12.0, weighted * 100.0)), 1)

        guidance = build_call_guidance(clean, best_category, nlp_risk_score)
        return {
            "semantic_similarity": round(semantic_sim, 4),
            "urgency_score": round(urgency_score, 4),
            "impersonation_score": round(impersonation_score, 4),
            "matched_triggers": matched_triggers,
            "detected_category": best_category,
            "nlp_risk_score": nlp_risk_score,
            "engine_mode": self.backend_mode,
            "reality_check": guidance["reality_check"],
            "questions_to_ask": guidance["questions_to_ask"],
            "end_of_call_actions": guidance["end_of_call_actions"],
        }
