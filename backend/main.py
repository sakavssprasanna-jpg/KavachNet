"""KavachNet FastAPI Backend (Phase 2 Engine 1 Active: NLP Semantic + URL Entropy/WHOIS)."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

try:
    from dotenv import dotenv_values, load_dotenv  # type: ignore

    _BACKEND_DIR = Path(__file__).resolve().parent
    for _env_file in (_BACKEND_DIR.parent / ".env", _BACKEND_DIR / ".env"):
        if _env_file.exists():
            _vals = dotenv_values(_env_file)
            _non_empty = any(str(v or "").strip() for v in _vals.values())
            load_dotenv(dotenv_path=_env_file, override=_non_empty)
except Exception:
    pass

logger = logging.getLogger("kavachnet.api")

from engines.call_classifier import (
    add_feedback_and_retrain,
    get_call_model_stats,
    get_model_stats,
    train_call_feedback,
    train_model_from_dataset,
)
from engines.evidence_vault import EvidenceVaultManager
from engines.incident_recovery_engine import IncidentRecoveryEngine
from engines.recovery_companion_engine import RecoveryCompanionEngine
from engines.nlp_engine import NlpScamEngine
from engines.url_engine import UrlEntropyEngine
from engines.url_matter_classifier import (
    get_url_matter_stats,
    predict_url_matter,
    train_on_url_matter_feedback,
)
from engines.vision_ela_engine import VisionElaEngine
from engines.vision_qr_engine import VisualQrEngine
from engines.voice_engine import VoiceGuardEngine

app = FastAPI(
    title="KavachNet AI Cyber Defense API",
    version="1.1.0",
    description="Multi-modal scam detection, semantic NLP, URL/WHOIS forensics, and 1930 evidence sealing.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

nlp_engine = NlpScamEngine()
url_engine = UrlEntropyEngine()
voice_engine = VoiceGuardEngine()
vision_engine = VisionElaEngine()
visual_qr_engine = VisualQrEngine(ocr_timeout_sec=15.0)
vault_manager = EvidenceVaultManager()
incident_engine = IncidentRecoveryEngine()
recovery_companion = RecoveryCompanionEngine()


@app.on_event("startup")
def _warmup_engines() -> None:
    has_gemini_key = bool(voice_engine._resolve_gemini_api_key())
    logger.info(
        "KavachNet Voice Guard startup: GEMINI_API_KEY configured=%s",
        has_gemini_key,
    )
    if (
        os.getenv("KAVACHNET_ALLOW_LOCAL_ASR_FALLBACK", "0") == "1"
        or os.getenv("KAVACHNET_ENABLE_LOCAL_ASR_FALLBACK", "0") == "1"
    ):
        voice_engine.preload_whisper()


class TextUrlScanRequest(BaseModel):
    message: str = ""
    url: str = ""


class VoiceScanRequest(BaseModel):
    file_name: str = "recording.wav"
    transcript: str


class VisionScanRequest(BaseModel):
    file_name: str
    is_preset: bool = False


class FamilySosRequest(BaseModel):
    contacts: List[Dict[str, str]]
    reason: str


def _verdict_from_score(score: float) -> str:
    if score >= 70:
        return "CRITICAL SCAM"
    if score >= 35:
        return "SUSPICIOUS"
    return "SAFE"


def _build_explanations(
    nlp_res: Dict[str, Any],
    url_res: Dict[str, Any],
    verdict: str,
) -> List[str]:
    explanations: List[str] = []
    sim_pct = round(nlp_res["semantic_similarity"] * 100, 1)
    urg_pct = round(nlp_res["urgency_score"] * 100, 1)
    imp_pct = round(nlp_res["impersonation_score"] * 100, 1)

    if nlp_res["nlp_risk_score"] >= 35 and sim_pct >= 45:
        explanations.append(
            f"Message matches known '{nlp_res['detected_category']}' scam patterns ({sim_pct}% semantic similarity)."
        )
    if nlp_res.get("detected_category") == "FAKE_JOB_INTERNSHIP_SCAM":
        explanations.append(
            "Legitimate employers and campus placement cells never demand registration, training, or laptop/kit fees for job or internship offers."
        )
    if urg_pct >= 25:
        explanations.append(
            f"Detected high psychological urgency/fear coercion ({urg_pct}%)."
        )
    if imp_pct >= 30:
        explanations.append(
            f"Authority or Indian bank/agency impersonation markers detected ({imp_pct}%)."
        )

    flags = url_res.get("lexical_flags", [])
    anomaly_flags = [f for f in flags if f != "VERIFIED_OFFICIAL_DOMAIN"]
    if "VERIFIED_OFFICIAL_DOMAIN" in flags and not anomaly_flags:
        explanations.append(
            "URL resolves to a verified official/allowlisted HTTPS domain."
        )
    if anomaly_flags:
        explanations.append(
            f"URL lexical & entropy anomalies flagged: {', '.join(anomaly_flags)}."
        )

    if (
        url_res["domain_age_days"] is not None
        and url_res["domain_age_days"] < 30
    ):
        explanations.append(
            f"WHOIS domain age is {url_res['domain_age_days']} days (< 30 days high-risk threshold)."
        )

    if not explanations:
        explanations.append(
            "No coercive Indian scam templates, authority impersonation, or phishing URL anomalies detected."
            if verdict == "SAFE"
            else "Moderate unverified signals detected; inspect sender authenticity before proceeding."
        )
    return explanations


def _build_recommended_actions(
    verdict: str, category: str = ""
) -> Dict[str, List[str]]:
    if verdict == "SAFE":
        return {
            "dos": [
                "Verify sender handles independently before entering sensitive credentials.",
                "Use official banking apps directly for KYC or account updates.",
            ],
            "donts": [
                "Never share OTP, CVV, MPIN, or UPI PIN over SMS or phone calls.",
            ],
        }

    if category == "FAKE_JOB_INTERNSHIP_SCAM":
        return {
            "dos": [
                "Verify the offer directly through your college placement cell or the company's official careers portal.",
                "Report fake recruitment handles/UPI IDs on cybercrime.gov.in and Chakshu (sancharsaathi.gov.in).",
                "Seal the offer message, payment link, and UPI ID in the KavachNet SHA-256 Evidence Vault.",
            ],
            "donts": [
                "Do NOT pay any registration, training, onboarding, laptop, or refundable deposit fee.",
                "Do NOT trust WhatsApp/Telegram-only HR offers with artificial 2-hour seat-cancellation deadlines.",
            ],
        }

    return {
        "dos": [
            "Block the sender and report the SMS/URL on Chakshu (sancharsaathi.gov.in).",
            "Verify directly inside your official bank app or by calling the official number on your card.",
            "Seal this scan in the KavachNet SHA-256 Evidence Vault and dial 1930 if money was lost.",
        ],
        "donts": [
            "Do NOT click the link, download any .apk file, or install AnyDesk/TeamViewer.",
            "Do NOT transfer funds to any 'RBI escrow' or 'verification' account.",
            "Do NOT panic over 'Digital Arrest' or midnight account-freeze threats.",
        ],
    }


@app.get("/api/health")
def health_check() -> Dict[str, Any]:
    gemini_configured = bool(voice_engine._resolve_gemini_api_key())
    local_fallback = (
        os.getenv("KAVACHNET_ALLOW_LOCAL_ASR_FALLBACK", "0") == "1"
        or os.getenv("KAVACHNET_ENABLE_LOCAL_ASR_FALLBACK", "0") == "1"
    )
    voice_mode = (
        "gemini_api"
        if gemini_configured
        else "local_fallback"
        if local_fallback
        else "awaiting_gemini_api_key"
    )
    return {
        "status": "active",
        "platform": "KavachNet",
        "nlp_backend": nlp_engine.backend_mode,
        "gemini_api_configured": gemini_configured,
        "voice_transcription_mode": voice_mode,
        "engines": [
            "nlp_semantic",
            "url_entropy_whois",
            "gemini_multimodal_voice" if gemini_configured else "voice_guard_ml",
            "opencv_ela",
            "sha256_vault",
        ],
    }


@app.post("/api/scan/text-url")
def scan_text_url(req: TextUrlScanRequest) -> Dict[str, Any]:
    nlp_res = nlp_engine.analyze_text(req.message)
    url_res = url_engine.analyze(text=req.message, url=req.url)

    nlp_score = float(nlp_res["nlp_risk_score"])
    url_score = float(url_res["url_risk_score"])
    has_urls = len(url_res["urls_analyzed"]) > 0
    has_text = bool(req.message.strip())

    if has_text and has_urls:
        if nlp_score < 20.0 and url_score < 20.0:
            # Both message and URL are benign/allowlisted -> stay strictly SAFE (< 20)
            risk_score = round(min(18.0, max(nlp_score, url_score)), 1)
        else:
            blended = 0.58 * nlp_score + 0.42 * url_score
            peak = max(nlp_score, url_score)
            risk_score = round(min(99.0, max(blended, 0.85 * peak)), 1)
    elif has_urls:
        risk_score = url_score
    else:
        risk_score = nlp_score

    verdict = _verdict_from_score(risk_score)
    explanations = _build_explanations(nlp_res, url_res, verdict)
    recommended_actions = _build_recommended_actions(
        verdict, str(nlp_res.get("detected_category", ""))
    )

    return {
        "risk_score": risk_score,
        "verdict": verdict,
        "nlp": nlp_res,
        "url": url_res,
        "reality_check": nlp_res.get("reality_check", ""),
        "questions_to_ask": nlp_res.get("questions_to_ask", []),
        "end_of_call_actions": nlp_res.get("end_of_call_actions", []),
        "explanations": explanations,
        "recommended_actions": recommended_actions,
    }


@app.post("/api/scan/voice")
async def scan_voice(
    file: Optional[UploadFile] = File(None),
    transcript: Optional[str] = Form(None),
    transcript_override: Optional[str] = Form(None),
    preset: Optional[str] = Form(None),
) -> Dict[str, Any]:
    try:
        file_bytes = await file.read() if file is not None else None
        filename = file.filename if file is not None else None
        res = voice_engine.analyze_voice(
            file_bytes=file_bytes,
            filename=filename,
            transcript=transcript,
            transcript_override=transcript_override,
            preset=preset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Voice scan failed: {exc}"
        ) from exc
    return {
        "audio_received": res["audio_received"],
        "audio_filename": res["audio_filename"],
        "audio_size_bytes": res["audio_size_bytes"],
        "audio_duration_sec": res["audio_duration_sec"],
        "asr_status": res["asr_status"],
        "transcription_engine": res["transcription_engine"],
        "speech_detected": res["speech_detected"],
        "api_transcription_used": res["api_transcription_used"],
        "transcription_note": res["transcription_note"],
        "prosody_status": res["prosody_status"],
        "detected_language": res["detected_language"],
        "risk_score": res["risk_score"],
        "verdict": res["verdict"],
        "ml_verdict": res["ml_verdict"],
        "call_category": res["call_category"],
        "fake_probability": res["fake_probability"],
        "ml_fake_probability": res["ml_fake_probability"],
        "model_confidence": res["model_confidence"],
        "rule_risk_score": res["rule_risk_score"],
        "context_sufficiency": res["context_sufficiency"],
        "calibration_note": res["calibration_note"],
        "detected_trap_type": res["detected_trap_type"],
        "evidence": res["evidence"],
        "authentic_signals": res["authentic_signals"],
        "call_progression": res["call_progression"],
        "why_fake": res["why_fake"],
        "top_learned_signals": res["top_learned_signals"],
        "top_signals": res["top_signals"],
        "ml_model_mode": res["ml_model_mode"],
        "metrics": res["metrics"],
        "impersonation_confidence": res["impersonation_confidence"],
        "urgency_score": res["urgency_score"],
        "speaking_rate_wpm": res["speaking_rate_wpm"],
        "baseline_wpm": res["baseline_wpm"],
        "acoustic_spoof_score": res["acoustic_spoof_score"],
        "duration_sec": res["duration_sec"],
        "claimed_agency": res["claimed_agency"],
        "asr_mode": res["asr_mode"],
        "prosody_mode": res["prosody_mode"],
        "file_name": res["file_name"],
        "call_matter": res["call_matter"],
        "transcript": res["transcript"],
        "segments": res["segments"],
        "red_flag_keywords": res["red_flag_keywords"],
        "extracted_indicators": res["extracted_indicators"],
        "reality_check": res["reality_check"],
        "trap_check_questions": res["trap_check_questions"],
        "questions_to_ask": res["questions_to_ask"],
        "end_of_call_actions": res["end_of_call_actions"],
        "explanations": res["explanations"],
        "recommended_actions": res["recommended_actions"],
    }


@app.post("/api/scan/visual-qr")
async def scan_visual_qr(
    file: Optional[UploadFile] = File(None),
    context_text: Optional[str] = Form(None),
) -> Dict[str, Any]:
    try:
        image_bytes = await file.read() if file is not None else None
        file_name = (
            file.filename
            if file is not None and file.filename
            else "uploaded_image.png"
        )
        return visual_qr_engine.analyze(
            image_bytes=image_bytes,
            file_name=file_name,
            context_text=context_text or "",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Visual & QR scan failed: {exc}"
        ) from exc


@app.post("/api/scan/image-qr")
async def scan_image_qr(
    file: Optional[UploadFile] = File(None),
    preset: Optional[str] = Form(None),
) -> Dict[str, Any]:
    image_bytes = await file.read() if file is not None else None
    file_name = (
        file.filename
        if file is not None and file.filename
        else "GPay_Receipt_Edited_24500_Screenshot.png"
        if preset == "edited-gpay-receipt"
        else "uploaded_image.png"
    )
    res = vision_engine.analyze(
        image_bytes=image_bytes, file_name=file_name, preset=preset
    )
    risk_score = float(res["risk_score"])
    verdict = _verdict_from_score(risk_score)

    explanations: List[str] = []
    if res["ela_anomaly_score"] >= 65:
        explanations.append(
            f"OpenCV Error Level Analysis detected high localized pixel tampering ({res['ela_anomaly_score']}/100)."
        )
    elif res["ela_anomaly_score"] >= 35:
        explanations.append(
            f"Moderate ELA residual variance ({res['ela_anomaly_score']}/100) observed; verify UTR in bank ledger."
        )
    else:
        explanations.append(
            f"Low ELA residual variance ({res['ela_anomaly_score']}/100); JPEG compression blocks appear consistent."
        )

    if res["qr_payload"]:
        explanations.append(
            f"Decoded QR payload ({res['qr_intent_type']}): {res['qr_payload'][:120]}"
        )
    if res.get("qr_flags"):
        explanations.append(
            f"QR/UPI risk flags: {', '.join(res['qr_flags'])}."
        )

    recommended_actions = (
        {
            "dos": [
                "Verify settled credit directly inside your official bank app before handing over goods.",
                "Seal forged payment screenshots in the SHA-256 Evidence Vault.",
            ],
            "donts": [
                "Never trust forwarded payment screenshots without bank SMS/statement confirmation.",
                "Never scan a QR code or enter your UPI PIN to receive money.",
            ],
        }
        if verdict != "SAFE"
        else {
            "dos": [
                "Confirm final settled transaction status inside your UPI/bank history.",
            ],
            "donts": [
                "Never share your UPI PIN or approve unexpected Collect Requests.",
            ],
        }
    )

    return {
        "risk_score": risk_score,
        "verdict": verdict,
        "tampering_probability": res["tampering_probability"],
        "ela_anomaly_score": res["ela_anomaly_score"],
        "qr_payload": res["qr_payload"],
        "upi_vpa": res["upi_vpa"],
        "ela_heatmap_base64": res["ela_heatmap_base64"],
        "original_image_base64": res["original_image_base64"],
        "file_name": res["file_name"],
        "is_preset": res["is_preset"],
        "merchant_name": res["merchant_name"],
        "claimed_amount": res["claimed_amount"],
        "utr_number": res["utr_number"],
        "qr_intent_type": res["qr_intent_type"],
        "tamper_regions": res["tamper_regions"],
        "metadata_mismatch": res["metadata_mismatch"],
        "explanations": explanations,
        "recommended_actions": recommended_actions,
    }


@app.post("/api/scan/vision-ela")
def scan_vision_ela(req: VisionScanRequest) -> Dict[str, Any]:
    res = vision_engine.analyze_payment_image(req.file_name, req.is_preset)
    verdict = _verdict_from_score(res["risk_score"])
    return {
        "modality": "ELA Vision & UPI",
        "fileName": req.file_name,
        "imagePreviewUrl": None,
        "isPresetReceipt": req.is_preset,
        "tamperingProbability": round(res["tampering_probability"] * 100, 1),
        "elaPeakIntensity": res["ela_anomaly_score"],
        "metadataMismatch": res["metadata_mismatch"],
        "upiVpa": res["upi_vpa"] or "N/A",
        "merchantName": res["merchant_name"],
        "claimedAmount": res["claimed_amount"],
        "utrNumber": res["utr_number"],
        "qrIntentType": res["qr_intent_type"],
        "tamperRegions": res["tamper_regions"],
        "riskScore": res["risk_score"],
        "verdict": verdict,
        "summary": f"Backend OpenCV ELA verdict: {verdict} ({res['risk_score']}/100).",
        "dos": ["Verify settled balance inside your official banking app."],
        "donts": ["Never enter UPI PIN to receive money."],
        "extractedIndicators": {
            "urls": [],
            "upiIds": [res["upi_vpa"]] if res["upi_vpa"] else [],
            "phones": [],
        },
    }


@app.post("/api/evidence/seal")
def seal_evidence(payload: Dict[str, Any]) -> Dict[str, Any]:
    return vault_manager.seal_incident(payload)


@app.post("/api/alerts/family-sos")
def send_family_sos(req: FamilySosRequest) -> Dict[str, Any]:
    return {
        "status": "dispatched",
        "deliveredCount": len(req.contacts),
        "reason": req.reason,
    }


class MlFeedbackRequest(BaseModel):
    text: str
    label: str


@app.get("/api/ml/status")
def ml_status() -> Dict[str, Any]:
    return get_model_stats()


@app.post("/api/ml/train")
def ml_train() -> Dict[str, Any]:
    return train_model_from_dataset()


@app.post("/api/ml/feedback")
def ml_feedback(req: MlFeedbackRequest) -> Dict[str, Any]:
    return add_feedback_and_retrain(text=req.text, label=req.label)


class UrlMatterScanRequest(BaseModel):
    text: str = ""
    url: str = ""


class UrlMatterTrainRequest(BaseModel):
    text: str
    label: Any
    trap_type: Optional[str] = None


@app.post("/api/scan/url-matter")
def scan_url_matter(req: UrlMatterScanRequest) -> Dict[str, Any]:
    ml_res = predict_url_matter(text=req.text, url=req.url)
    url_meta = ml_res.pop("url_meta", None) or url_engine.analyze(
        text=req.text, url=req.url
    )
    ml_verdict = str(ml_res["verdict"])
    ui_verdict = (
        "CRITICAL SCAM"
        if ml_verdict == "SCAM_TRAP"
        else "SUSPICIOUS"
        if ml_verdict == "SUSPICIOUS"
        else "UNKNOWN"
        if ml_verdict == "UNKNOWN"
        else "SAFE"
    )
    risk_score = round(float(ml_res["scam_probability"]) * 100.0, 1)
    return {
        **ml_res,
        "risk_score": risk_score,
        "ui_verdict": ui_verdict,
        "url_entropy": url_meta.get("max_entropy", 0.0),
        "domain_age_days": url_meta.get("domain_age_days"),
        "lexical_flags": url_meta.get("lexical_flags", []),
    }


@app.get("/api/ml/url-matter-stats")
def url_matter_stats() -> Dict[str, Any]:
    return get_url_matter_stats()


@app.post("/api/ml/train-url-matter")
def train_url_matter(req: UrlMatterTrainRequest) -> Dict[str, Any]:
    try:
        return train_on_url_matter_feedback(
            text=req.text, label=req.label, trap_type=req.trap_type
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


class CallTrainRequest(BaseModel):
    text: str
    label: Any
    trap_type: Optional[str] = None


@app.get("/api/ml/call-stats")
def call_ml_stats() -> Dict[str, Any]:
    return get_call_model_stats()


@app.post("/api/ml/train-call")
def train_call_ml(req: CallTrainRequest) -> Dict[str, Any]:
    try:
        return train_call_feedback(
            text=req.text, label=req.label, trap_type=req.trap_type
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


class IncidentInvestigateRequest(BaseModel):
    scam_type: str = "upi_bank_fraud"
    incident_datetime: str = ""
    amount_inr: Optional[Any] = None
    suspect_identifiers: str = ""
    victim_name: Optional[str] = None
    bank_or_platform: Optional[str] = None
    summary: str = ""
    evidence_hashes: List[Dict[str, Any]] = []
    completed_actions: List[str] = []


@app.post("/api/incident/investigate")
def investigate_incident(req: IncidentInvestigateRequest) -> Dict[str, Any]:
    return incident_engine.investigate(
        scam_type=req.scam_type,
        incident_datetime=req.incident_datetime,
        amount_inr=req.amount_inr,
        suspect_identifiers=req.suspect_identifiers,
        victim_name=req.victim_name,
        bank_or_platform=req.bank_or_platform,
        summary=req.summary,
        evidence_hashes=req.evidence_hashes,
        completed_actions=req.completed_actions,
    )


@app.post("/api/incident/evidence-hash")
async def hash_incident_evidence(
    file: Optional[UploadFile] = File(None),
    text_artifact: Optional[str] = Form(None),
    label: Optional[str] = Form(None),
) -> Dict[str, Any]:
    if file is not None:
        raw_bytes = await file.read()
        file_name = file.filename or (label or "uploaded_evidence.bin")
        media_type = file.content_type or "application/octet-stream"
    elif text_artifact and text_artifact.strip():
        clean_text = text_artifact.strip()
        raw_bytes = clean_text.encode("utf-8")
        file_name = (label or "Pasted_Evidence_Log.txt").strip()
        media_type = "text/plain"
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide an evidence file or non-empty pasted text artifact.",
        )

    try:
        return incident_engine.hash_evidence(
            raw_bytes=raw_bytes,
            file_name=file_name,
            media_type=media_type,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


class IncidentCompanionRequest(BaseModel):
    question: str
    case_context: Optional[Dict[str, Any]] = None
    completed_checklist_ids: List[str] = []
    evidence_hashes: List[Dict[str, Any]] = []
    complaint_draft: Optional[str] = None
    chat_history: List[Dict[str, str]] = []


@app.post("/api/incident/companion")
def ask_incident_companion(req: IncidentCompanionRequest) -> Dict[str, Any]:
    try:
        return recovery_companion.ask(
            question=req.question,
            case_context=req.case_context,
            completed_checklist_ids=req.completed_checklist_ids,
            evidence_hashes=req.evidence_hashes,
            complaint_draft=req.complaint_draft,
            chat_history=req.chat_history,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


class IncidentAppendDemandRequest(BaseModel):
    existing_case: Dict[str, Any]
    additional_amount_inr: Optional[Any] = None
    demand_datetime: str = ""
    demand_note: str = ""
    additional_identifiers: str = ""
    victim_name: Optional[str] = None
    summary_override: Optional[str] = None
    evidence_hashes: List[Dict[str, Any]] = []
    completed_actions: List[str] = []
    confirmed: bool = False


@app.post("/api/incident/append-demand")
def append_incident_demand(req: IncidentAppendDemandRequest) -> Dict[str, Any]:
    try:
        return incident_engine.append_demand(
            existing_case=req.existing_case,
            additional_amount_inr=req.additional_amount_inr,
            demand_datetime=req.demand_datetime,
            demand_note=req.demand_note,
            additional_identifiers=req.additional_identifiers,
            victim_name=req.victim_name,
            summary_override=req.summary_override,
            evidence_hashes=req.evidence_hashes,
            completed_actions=req.completed_actions,
            confirmed=req.confirmed,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
