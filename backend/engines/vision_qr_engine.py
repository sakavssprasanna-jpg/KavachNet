"""Deterministic, non-blocking Visual & QR Shield Engine with Company RAG Check.

100% deterministic across repeated uploads of the same image:
- Zero random number generation, zero timestamp jitter, zero filename-based scoring,
  and zero network WHOIS timeouts.
- Decodes QR payloads via OpenCV cv2.QRCodeDetector as structured items
  ({payload, type: 'upi' | 'url' | 'text', risk_flags}).
- Extracts visible post/screenshot text via cached RapidOCR with strict timeout guard.
- Retrieves verified company domains & LinkedIn scam rules from
  backend/data/company_verification_kb.json (`company_check`).
- Applies false-positive guard for ordinary currency amounts / phone numbers in college notices.
- Honors live user-trained samples (`Mark & Train`) via reloaded ML classifier without
  overriding them with static heuristics.
- Returns NEEDS_CONTEXT / LOW_CONFIDENCE on generic low-signal graphics.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import importlib.util
import io
import json
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from engines.url_engine import ALLOWLISTED_DOMAINS, UrlEntropyEngine, _split_domain_parts
from engines.url_matter_classifier import (
    _SAFETY_WARNING_RE,
    _analyze_credential_intent,
    extract_embedded_urls,
    find_user_trained_match,
    normalize_matter_payload,
    predict_url_matter,
)
from engines.vision_ela_engine import VisionElaEngine

KB_PATH = Path(__file__).resolve().parent.parent / "data" / "company_verification_kb.json"

UPI_HANDLE_REGEX = re.compile(
    r"[a-zA-Z0-9._-]+@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|paytm|ibl|axl|upi|icici|sbi|hdfcbank|axisbank|airtel)",
    re.IGNORECASE,
)
PHONE_REGEX = re.compile(r"(?:\+91[\s-]?)?[6-9]\d{9}")

SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "cutt.ly",
        "is.gd",
        "rebrand.ly",
        "shorturl.at",
        "rb.gy",
        "t.ly",
        "goo.gl",
        "ow.ly",
        "tiny.cc",
    }
)

GOOGLE_FORM_DOMAINS = frozenset({"forms.gle", "docs.google.com"})

# Careful false-positive guard: do NOT include bare currency ("rs", "₹", "fee", "stipend") or phone numbers
EXPLICIT_SCAM_PATTERNS: Tuple[Tuple[str, float, str], ...] = (
    ("registration fee", 0.35, "upfront registration fee demand"),
    ("training fee", 0.35, "upfront training fee demand"),
    ("processing fee", 0.35, "processing fee demand"),
    ("onboarding fee", 0.35, "onboarding fee demand"),
    ("laptop fee", 0.36, "upfront laptop/kit fee demand"),
    ("security deposit", 0.35, "security deposit demand"),
    ("certificate fee", 0.35, "certificate fee demand"),
    ("upi pin", 0.45, "UPI PIN prompt"),
    ("enter pin", 0.40, "PIN entry prompt"),
    ("share otp", 0.42, "OTP sharing request"),
    ("enter otp", 0.38, "OTP entry request"),
    ("scan qr to receive", 0.48, "QR-to-receive money trap"),
    ("scan to receive", 0.48, "QR-to-receive money trap"),
    ("digital arrest", 0.50, "Digital Arrest intimidation claim"),
    ("non-bailable warrant", 0.45, "fake warrant intimidation"),
    ("stay on video call", 0.42, "video-call isolation coercion"),
    ("do not disconnect", 0.36, "isolation coercion"),
    ("kyc blocked", 0.38, "KYC suspension threat"),
    ("kyc update", 0.28, "urgent KYC verification lure"),
    ("account blocked", 0.36, "account suspension scare"),
    ("account suspended", 0.36, "account suspension scare"),
    ("anydesk", 0.44, "remote screen-sharing app (AnyDesk)"),
    ("teamviewer", 0.44, "remote screen-sharing app (TeamViewer)"),
    ("quicksupport", 0.44, "remote screen-sharing app (QuickSupport)"),
    ("assured internship", 0.30, "assured internship bait"),
    ("no interview", 0.32, "no-interview direct selection lure"),
    ("without interview", 0.32, "no-interview direct selection lure"),
    ("first come first serve", 0.28, "artificial seat scarcity"),
    ("first-come-first-served", 0.28, "artificial seat scarcity"),
    ("add friends", 0.26, "friend-referral group pressure"),
    ("bring friends", 0.26, "friend-referral group pressure"),
    ("add 5", 0.22, "friend-referral group quota"),
    ("lottery", 0.34, "lottery prize bait"),
    ("claim prize", 0.34, "prize claim lure"),
)

COLLEGE_NOTICE_HINTS: Tuple[str, ...] = (
    "college",
    "university",
    "department",
    "faculty",
    "coordinator",
    "auditorium",
    "seminar",
    "hackathon",
    "campus",
    "principal",
    "students from all branches",
)

BENIGN_RESOURCE_HINTS: Tuple[str, ...] = (
    "documentation",
    "syllabus",
    "lecture notes",
    "official portal",
    "department seminar",
    "campus notice",
    "no fees",
    "zero fee",
    "free entry",
    "github.com",
)

OFFICIAL_CLAIM_HINTS: Tuple[str, ...] = (
    "official",
    "recruitment",
    "placement",
    "examination",
    "exam",
    "hall ticket",
    "admit card",
    "scholarship",
    "fellowship",
    "graduate trainee",
    "trainee",
    "walk-in",
    "walk in",
    "career",
    "careers",
    "systems",
    "technologies",
    "solutions",
    "labs",
    "enterprises",
    "pvt",
    "corp",
    "govt",
    "government",
    "ministry",
    "aicte",
    "ugc",
)

INSTITUTIONAL_CONTEXT_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "placement": (
        "placement",
        "campus drive",
        "tpo",
        "training and placement",
        "off-campus",
        "off campus",
        "walk-in",
        "walk in",
        "graduate trainee",
        "internship",
        "recruit",
    ),
    "examination": (
        "exam",
        "examination",
        "hall ticket",
        "admit card",
        "revaluation",
        "semester",
        "timetable",
        "exam fee",
        "question paper",
    ),
    "scholarship": (
        "scholarship",
        "fellowship",
        "merit aid",
        "freeship",
        "stipend",
        "financial aid",
    ),
    "event": (
        "hackathon",
        "techfest",
        "fest",
        "symposium",
        "workshop",
        "seminar",
        "conference",
        "cultural",
        "summit",
        "bootcamp",
        "event",
        "registration",
    ),
    "college_academic": (
        "college",
        "university",
        "institute",
        "iit",
        "nit",
        "iiit",
        "campus",
        "department",
        "faculty",
        "dean",
        "principal",
        "student portal",
        "circular",
        "notice",
    ),
}

DEFAULT_THIRD_PARTY_PLATFORMS = frozenset(
    {
        "unstop.com",
        "devfolio.co",
        "eventbrite.com",
        "lu.ma",
        "meetup.com",
        "konfhub.com",
        "townscript.com",
        "forms.gle",
        "docs.google.com",
        "allevents.in",
    }
)

INSTITUTION_NAME_REGEX = re.compile(
    r"\b([A-Z][A-Za-z0-9&.'-]*(?:\s+[A-Z][A-Za-z0-9&.'-]*){0,5}\s*(?:University|College|Institute\s+of\s+Technology|Institute|Academy))(?=\b|[A-Z])"
)
IIT_NIT_REGEX = re.compile(
    r"\b((?:IIT|NIT|IIIT)\s+[A-Z][a-z]+)\b"
)

INFORMATIONAL_URL_FLAGS = frozenset(
    {
        "VERIFIED_OFFICIAL_DOMAIN",
        "INSUFFICIENT_REPUTATION_DATA",
        "RESERVED_DOCUMENTATION_DOMAIN",
    }
)


class VisualQrEngine:
    """Fast, deterministic screenshot OCR + QR decoder + Company RAG + ML verifier."""

    def __init__(self, ocr_timeout_sec: float = 12.0, kb_path: Path = KB_PATH) -> None:
        self.ocr_timeout_sec = ocr_timeout_sec
        self.kb_path = kb_path
        self._kb_cache: Optional[Dict[str, Any]] = None
        self._ocr_engine: Any = None
        self._ocr_lock = threading.Lock()
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="kavach_visual_qr"
        )
        # Strictly deterministic lexical-only URL checker (no network WHOIS jitter)
        self.url_engine = UrlEntropyEngine(whois_timeout_sec=0.0, enable_whois=False)
        self.ela_engine = VisionElaEngine(ela_quality=90)

    def _load_company_kb(self) -> Dict[str, Any]:
        if self._kb_cache is not None:
            return self._kb_cache
        if not self.kb_path.exists():
            self._kb_cache = {"companies": [], "linkedin_scam_patterns": []}
            return self._kb_cache
        try:
            with self.kb_path.open("r", encoding="utf-8") as f:
                self._kb_cache = json.load(f)
        except Exception:
            self._kb_cache = {"companies": [], "linkedin_scam_patterns": []}
        return self._kb_cache

    def _get_ocr_engine(self) -> Any:
        if self._ocr_engine is not None:
            return self._ocr_engine
        if importlib.util.find_spec("rapidocr_onnxruntime") is None:
            return None
        with self._ocr_lock:
            if self._ocr_engine is None:
                from rapidocr_onnxruntime import RapidOCR  # type: ignore

                self._ocr_engine = RapidOCR()
        return self._ocr_engine

    @staticmethod
    def _decode_image(image_bytes: bytes) -> Optional[Any]:
        """Decodes PNG/JPG/WEBP bytes into BGR numpy ndarray deterministically."""
        if not image_bytes:
            return None
        try:
            import cv2  # type: ignore
            import numpy as np  # type: ignore

            arr = np.frombuffer(image_bytes, dtype=np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            if img is not None:
                return img
        except Exception:
            pass

        try:
            import numpy as np  # type: ignore
            from PIL import Image  # type: ignore

            pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
            rgb = np.array(pil_img)
            return rgb[:, :, ::-1].copy()
        except Exception:
            return None

    @staticmethod
    def _detect_qr_with_status(bgr_img: Any) -> Tuple[List[str], int, str]:
        """Deterministic multi-pass, masked & tiled QR decoder returning (payloads, undecodable_count, qr_visual_status)."""
        if bgr_img is None or importlib.util.find_spec("cv2") is None:
            return [], 0, "NOT_RUN"

        import cv2  # type: ignore
        import numpy as np  # type: ignore

        detector = cv2.QRCodeDetector()
        found: List[str] = []
        decoded_polys: List[Any] = []

        def _collect_val(raw_val: Any) -> str:
            s = str(raw_val or "").strip()
            if s and s not in found:
                found.append(s)
            return s

        def _scan_image(frame: Any, offset_x: int = 0, offset_y: int = 0, scale_inv: float = 1.0) -> Tuple[List[Any], int]:
            """Scans a frame with Multi + Single detectors and returns (new_decoded_polys_in_orig_coords, raw_pts_seen)."""
            frame_polys: List[Any] = []
            pts_seen = 0
            try:
                ok, decoded_info, points, _ = detector.detectAndDecodeMulti(frame)
                if points is not None:
                    pts_seen = max(pts_seen, len(points))
                if ok and decoded_info:
                    for idx, raw_item in enumerate(decoded_info):
                        val = _collect_val(raw_item)
                        if val and points is not None and idx < len(points):
                            poly = np.asarray(points[idx], dtype=np.float32) * scale_inv
                            poly[:, 0] += offset_x
                            poly[:, 1] += offset_y
                            frame_polys.append(poly)
            except Exception:
                pass

            if not frame_polys:
                try:
                    val, pts_single, _ = detector.detectAndDecode(frame)
                    if pts_single is not None and len(pts_single) > 0:
                        pts_seen = max(pts_seen, 1)
                    s_val = _collect_val(val)
                    if s_val and pts_single is not None and len(pts_single) > 0:
                        poly = np.asarray(pts_single[0], dtype=np.float32) * scale_inv
                        poly[:, 0] += offset_x
                        poly[:, 1] += offset_y
                        frame_polys.append(poly)
                except Exception:
                    pass

            return frame_polys, pts_seen

        def _mask_polys(base_img: Any, polys: List[Any], pad: int = 8) -> Any:
            masked = base_img.copy()
            ih, iw = masked.shape[:2]
            for poly in polys:
                xs = poly[:, 0]
                ys = poly[:, 1]
                x1 = max(0, int(np.floor(xs.min())) - pad)
                y1 = max(0, int(np.floor(ys.min())) - pad)
                x2 = min(iw, int(np.ceil(xs.max())) + pad)
                y2 = min(ih, int(np.ceil(ys.max())) + pad)
                if x2 > x1 and y2 > y1:
                    cv2.rectangle(masked, (x1, y1), (x2, y2), 255, thickness=-1)
            return masked

        gray = cv2.cvtColor(bgr_img, cv2.COLOR_BGR2GRAY)
        h, w = gray.shape[:2]

        # Pass 1: Full-frame color, grayscale, and upscaled grayscale
        full_candidates: List[Tuple[Any, float]] = [(bgr_img, 1.0), (gray, 1.0)]
        if max(h, w) < 1000:
            full_candidates.append(
                (
                    cv2.resize(gray, (w * 2, h * 2), interpolation=cv2.INTER_CUBIC),
                    0.5,
                )
            )
        for frame, scale_inv in full_candidates:
            polys, _ = _scan_image(frame, 0, 0, scale_inv)
            decoded_polys.extend(polys)

        # Pass 2: Iterative masking (erases decoded QRs to reveal secondary/smaller QRs)
        work_gray = _mask_polys(gray, decoded_polys) if decoded_polys else gray.copy()
        for _ in range(5):
            iter_polys: List[Any] = []
            for frame, scale_inv in (
                (work_gray, 1.0),
                (
                    cv2.resize(work_gray, (w * 2, h * 2), interpolation=cv2.INTER_CUBIC),
                    0.5,
                )
                if max(h, w) < 1200
                else (work_gray, 1.0),
            ):
                polys, _ = _scan_image(frame, 0, 0, scale_inv)
                if polys:
                    iter_polys.extend(polys)
            if not iter_polys:
                break
            decoded_polys.extend(iter_polys)
            work_gray = _mask_polys(work_gray, iter_polys)

        # Pass 3: Contour-based square-region localization with symmetric white quiet-zone padding
        # (cleanly isolates multi-QR poster regions where margins/text confuse full-frame detectors)
        try:
            _, bin_inv = cv2.threshold(work_gray, 165, 255, cv2.THRESH_BINARY_INV)
            k_sz = max(7, min(15, min(h, w) // 55))
            if k_sz % 2 == 0:
                k_sz += 1
            dilated = cv2.dilate(bin_inv, np.ones((k_sz, k_sz), np.uint8), iterations=1)
            contours, _ = cv2.findContours(
                dilated, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE
            )
            candidates_boxes: List[Tuple[int, int, int, int, int]] = []
            for cnt in contours:
                bx, by, bw, bh = cv2.boundingRect(cnt)
                if bw < 36 or bh < 36:
                    continue
                aspect = bw / float(max(1, bh))
                if 0.55 <= aspect <= 1.85 and (bw * bh) >= 1400:
                    candidates_boxes.append((bw * bh, bx, by, bw, bh))
            candidates_boxes.sort(key=lambda t: t[0], reverse=True)
            for _, bx, by, bw, bh in candidates_boxes[:12]:
                roi = work_gray[by : by + bh, bx : bx + bw]
                pad_q = 24
                padded_roi = cv2.copyMakeBorder(
                    roi, pad_q, pad_q, pad_q, pad_q, cv2.BORDER_CONSTANT, value=255
                )
                roi_attempts = [
                    (padded_roi, 1.0),
                    (
                        cv2.resize(
                            padded_roi,
                            (0, 0),
                            fx=0.5,
                            fy=0.5,
                            interpolation=cv2.INTER_AREA,
                        ),
                        2.0,
                    ),
                    (
                        cv2.resize(
                            padded_roi,
                            (0, 0),
                            fx=1.5,
                            fy=1.5,
                            interpolation=cv2.INTER_CUBIC,
                        ),
                        1.0 / 1.5,
                    ),
                ]
                if max(padded_roi.shape[:2]) < 360:
                    roi_attempts.append(
                        (
                            cv2.resize(
                                padded_roi,
                                (padded_roi.shape[1] * 2, padded_roi.shape[0] * 2),
                                interpolation=cv2.INTER_NEAREST,
                            ),
                            0.5,
                        )
                    )
                for attempt_img, s_inv in roi_attempts:
                    polys, _ = _scan_image(attempt_img, bx - pad_q, by - pad_q, s_inv)
                    if polys:
                        decoded_polys.extend(polys)
                        work_gray = _mask_polys(work_gray, polys)
                        break
        except Exception:
            pass

        # Pass 4: Fallback 2x2 quadrants on remaining unmasked regions if needed
        if h >= 120 and w >= 120:
            mx = w // 2
            my = h // 2
            for x1, y1, x2, y2 in (
                (0, 0, mx, my),
                (mx, 0, w, my),
                (0, my, mx, h),
                (mx, my, w, h),
            ):
                if (x2 - x1) < 48 or (y2 - y1) < 48:
                    continue
                crop = work_gray[y1:y2, x1:x2]
                if np.min(crop) > 220:
                    continue
                padded_crop = cv2.copyMakeBorder(
                    crop, 20, 20, 20, 20, cv2.BORDER_CONSTANT, value=255
                )
                polys, _ = _scan_image(padded_crop, x1 - 20, y1 - 20, 1.0)
                if polys:
                    decoded_polys.extend(polys)
                    work_gray = _mask_polys(work_gray, polys)

        # Pass 5: Count any remaining undecodable QR finder patterns after masking decoded QRs
        _, undecodable_count = _scan_image(work_gray, 0, 0, 1.0)

        if found:
            visual_status = "QR_DECODED"
        elif undecodable_count > 0:
            visual_status = "UNDECODABLE_QR_PATTERN"
        else:
            visual_status = "NO_QR_PATTERN_DETECTED"
        return found, undecodable_count, visual_status

    @classmethod
    def _detect_qr_raw(cls, bgr_img: Any) -> List[str]:
        """Deterministic multi-scale QR code decoding using cv2.QRCodeDetector."""
        found, _, _ = cls._detect_qr_with_status(bgr_img)
        return found

    def _classify_qr_items(
        self, raw_qrs: List[str], undecodable_count: int = 0
    ) -> Tuple[
        List[Dict[str, Any]],
        Dict[str, Any],
        Optional[str],
        List[str],
        float,
        List[str],
        List[Dict[str, Any]],
    ]:
        """Builds backward-compatible qr_codes and detailed qr_evidence audit."""
        qr_items: List[Dict[str, Any]] = []
        primary_vpa: Optional[str] = None
        extra_upi_ids: List[str] = []
        max_upi_bonus = 0.0
        qr_urls: List[str] = []
        qr_url_analyses: List[Dict[str, Any]] = []

        for idx, raw in enumerate(raw_qrs, start=1):
            low = raw.lower()
            flags: List[str] = []
            limitations: List[str] = []
            payload_type = "unknown"
            hostname: Optional[str] = None
            registered_domain: Optional[str] = None
            scheme: Optional[str] = None
            https_status = "NOT_APPLICABLE"
            redirect_followed = False
            redirect_status = "NOT_FOLLOWED"
            domain_reputation = "NOT_APPLICABLE"
            url_classification = "NOT_APPLICABLE"
            platform_owner: Optional[str] = None

            if low.startswith("upi://"):
                qtype = "upi"
                payload_type = "payment_uri"
                scheme = "upi"
                parsed = urlparse(raw)
                qs = parse_qs(parsed.query)
                vpa = qs.get("pa", [None])[0]
                amount = qs.get("am", [None])[0]
                mode = (qs.get("mode", [""])[0] or "").lower()

                if vpa:
                    if not primary_vpa:
                        primary_vpa = vpa
                    if vpa not in extra_upi_ids:
                        extra_upi_ids.append(vpa)

                if "collect" in low or mode == "02":
                    flags.append(
                        "UPI collect/debit request — scanning authorizes money outflow, never incoming refunds or rewards."
                    )
                    max_upi_bonus = max(max_upi_bonus, 0.90)
                else:
                    flags.append(
                        f"UPI payment QR ({vpa or 'unknown VPA'}) — receiving money never requires scanning a QR or entering a UPI PIN."
                    )
                    max_upi_bonus = max(max_upi_bonus, 0.56)

                if amount:
                    try:
                        amt_val = float(amount)
                        if amt_val >= 5000:
                            flags.append(f"Pre-filled debit amount of Rs {amount}.")
                            max_upi_bonus = max(max_upi_bonus, 0.72)
                    except ValueError:
                        pass

                domain_reputation = "UPI_PAYMENT_URI"
                limitations.append(
                    "NPCI live merchant/VPA bank verification was not queried offline; payee authenticity requires confirming inside your UPI app."
                )

            elif re.match(r"^https?://", low) or extract_embedded_urls(raw):
                qtype = "url"
                payload_type = "url"
                extracted = extract_embedded_urls(raw) or [raw]
                qr_urls.extend(extracted)
                target_url = extracted[0]
                u_meta = self.url_engine.analyze(text=target_url)
                u_info = (u_meta.get("urls_analyzed") or [None])[0]

                if u_info:
                    qr_url_analyses.append(u_info)
                    scheme = str(u_info.get("scheme") or "") or None
                    hostname = str(u_info.get("hostname") or "") or None
                    registered_domain = str(u_info.get("registered_domain") or "") or None
                    url_classification = str(u_info.get("url_classification") or "UNKNOWN")
                    domain_reputation = str(
                        u_info.get("reputation") or "INSUFFICIENT_REPUTATION_DATA"
                    )
                    https_status = (
                        "HTTPS"
                        if scheme == "https"
                        else "INSECURE_HTTP"
                        if scheme == "http"
                        else "MISSING_SCHEME"
                    )
                    # Filter informational flags OUT of risk_flags so official/unknown labels never masquerade as threats
                    for fl in u_info.get("lexical_flags", []):
                        if fl not in INFORMATIONAL_URL_FLAGS and fl not in flags:
                            flags.append(fl)
                else:
                    candidate = target_url if "://" in target_url else f"https://{target_url}"
                    parsed_c = urlparse(candidate)
                    scheme = parsed_c.scheme or None
                    hostname = (parsed_c.hostname or "").lower() or None
                    registered_domain = (
                        _split_domain_parts(hostname)["registered_domain"]
                        if hostname
                        else None
                    )
                    https_status = (
                        "HTTPS"
                        if scheme == "https"
                        else "INSECURE_HTTP"
                        if scheme == "http"
                        else "MISSING_SCHEME"
                    )
                    url_classification = "UNKNOWN"
                    domain_reputation = "INSUFFICIENT_REPUTATION_DATA"

                host_l = (hostname or "").lower()
                reg_l = (registered_domain or "").lower()
                if host_l in GOOGLE_FORM_DOMAINS or reg_l in GOOGLE_FORM_DOMAINS:
                    platform_owner = "Google Forms (Google LLC)"
                else:
                    platform_owner = None
                if host_l in SHORTENER_DOMAINS or reg_l in SHORTENER_DOMAINS:
                    flags.append(
                        f"SHORTENED_URL_DETECTED ({host_l}) — hides final target."
                    )
                    redirect_status = "SHORTENER_DETECTED_NOT_FOLLOWED"
                    limitations.append(
                        "Shortened URL redirect destination was NOT followed or fetched over HTTP."
                    )
                elif any(f.startswith("AT_SYMBOL_REDIRECT") for f in flags):
                    redirect_status = "AT_REDIRECT_SYNTAX_NOT_FOLLOWED"
                    limitations.append(
                        "Redirect URL target was NOT followed or fetched over HTTP."
                    )
                else:
                    limitations.append(
                        "Live HTTP redirect/destination page content was not fetched or followed."
                    )

                if u_info and u_info.get("is_official") and scheme == "https":
                    limitations.append(
                        "Domain matches KavachNet official HTTPS allowlist; external WHOIS/live page content was not queried."
                    )
                else:
                    limitations.append(
                        "WHOIS domain age and external live threat-intel feeds are unavailable in deterministic offline mode."
                    )
            else:
                qtype = "text"
                payload_type = "text" if raw.strip() else "unknown"
                https_status = "NOT_APPLICABLE"
                domain_reputation = "NOT_APPLICABLE"
                url_classification = "NOT_APPLICABLE"
                vpas = UPI_HANDLE_REGEX.findall(raw)
                if vpas:
                    if not primary_vpa:
                        primary_vpa = vpas[0]
                    extra_upi_ids.extend(v for v in vpas if v not in extra_upi_ids)
                    flags.append(f"Contains UPI ID: {vpas[0]}")
                limitations.append(
                    "Plain-text QR payload contains no URL or verified cryptographic signature; sender context is unverified."
                )

            qr_items.append(
                {
                    "index": idx,
                    "status": "DETECTED",
                    "payload": raw,
                    "type": qtype,
                    "payload_type": payload_type,
                    "scheme": scheme,
                    "hostname": hostname,
                    "registered_domain": registered_domain,
                    "https_status": https_status,
                    "redirect_followed": redirect_followed,
                    "redirect_status": redirect_status,
                    "domain_reputation": domain_reputation,
                    "url_classification": url_classification,
                    "platform_owner": platform_owner,
                    "risk_flags": flags,
                    "risk_indicators": list(flags),
                    "verification_limitations": limitations,
                }
            )

        total_detected_count = len(qr_items) + undecodable_count
        if qr_items:
            qr_detection_status = "DETECTED"
            qr_note = (
                f"Detected {total_detected_count} QR code(s), decoded {len(qr_items)} deterministically via OpenCV."
                if undecodable_count == 0
                else f"Detected {total_detected_count} QR code(s), decoded {len(qr_items)} ({undecodable_count} undecodable)."
            )
        elif undecodable_count > 0:
            qr_detection_status = "UNKNOWN"
            qr_note = f"Detected {total_detected_count} QR pattern(s) visually, but payload could not be decoded (damaged/low contrast). Do not assume safe."
        else:
            qr_detection_status = "NOT_DETECTED"
            qr_note = "No QR code detected in the uploaded image."

        qr_evidence = {
            "qr_detection_status": qr_detection_status,
            "qr_count": len(qr_items),
            "decoded_count": len(qr_items),
            "total_detected_count": total_detected_count,
            "undecodable_count": undecodable_count,
            "items": qr_items,
            "verification_note": qr_note,
        }

        return (
            qr_items,
            qr_evidence,
            primary_vpa,
            extra_upi_ids,
            max_upi_bonus,
            qr_urls,
            qr_url_analyses,
        )

    def _run_rapid_ocr(self, bgr_img: Any) -> Tuple[str, str, str]:
        """Runs cached RapidOCR deterministically on a downscaled image."""
        ocr = self._get_ocr_engine()
        if ocr is None:
            return "", "OCR engine unavailable; text-based image analysis is incomplete.", "FAILED"

        import cv2  # type: ignore

        img = bgr_img
        h, w = img.shape[:2]
        max_dim = max(h, w)
        if max_dim > 1400:
            scale = 1400.0 / float(max_dim)
            img = cv2.resize(
                img,
                (max(1, int(w * scale)), max(1, int(h * scale))),
                interpolation=cv2.INTER_AREA,
            )

        res, _ = ocr(img)
        if not res:
            return "", "OCR completed cleanly; no readable text regions detected in image.", "SUCCESS"

        def _sort_key(item: Any) -> Tuple[int, int]:
            try:
                box = item[0]
                return (int(round(box[0][1] / 12.0)), int(round(box[0][0])))
            except Exception:
                return (0, 0)

        lines: List[str] = []
        for item in sorted(res, key=_sort_key):
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                txt = str(item[1] or "").strip()
                if txt:
                    lines.append(txt)
        joined = "\n".join(lines).strip()
        if joined:
            return (
                joined,
                f"Extracted {len(lines)} text lines deterministically via RapidOCR.",
                "SUCCESS",
            )
        return "", "OCR completed cleanly; no readable text detected in image.", "SUCCESS"

    def _extract_text_bounded(self, bgr_img: Any) -> Tuple[str, str, str]:
        """Runs optional OCR inside a strict timeout guard so endpoint never hangs."""
        if bgr_img is None:
            return "", "Could not decode image bytes.", "FAILED"
        if importlib.util.find_spec("rapidocr_onnxruntime") is None:
            return (
                "",
                "Local OCR unavailable; text-based image analysis could not be completed.",
                "FAILED",
            )

        future = self._executor.submit(self._run_rapid_ocr, bgr_img)
        try:
            return future.result(timeout=self.ocr_timeout_sec)
        except concurrent.futures.TimeoutError:
            return (
                "",
                f"OCR timed out after {self.ocr_timeout_sec:.0f}s; text-based image analysis is incomplete. Evaluated decoded QR payloads without inventing OCR text.",
                "TIMEOUT",
            )
        except Exception as exc:
            return (
                "",
                f"OCR failed ({type(exc).__name__}); text-based image analysis is incomplete.",
                "FAILED",
            )

    def _build_url_evidence(
        self,
        url_analyses: List[Dict[str, Any]],
        company_check: Dict[str, Any],
        third_party_platforms: Optional[frozenset[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Builds transparent per-URL analysis evidence matching URL Shield diagnostics."""
        evidence: List[Dict[str, Any]] = []
        matched_companies = company_check.get("matched_companies") or []
        matched_institutions = company_check.get("matched_institutions") or []
        matched_entities = matched_institutions or matched_companies
        is_mismatch = company_check.get("link_alignment") == "MISMATCH"
        official_domains = set(company_check.get("official_domains") or [])
        tp_set = third_party_platforms or DEFAULT_THIRD_PARTY_PLATFORMS

        for u in url_analyses:
            exact_url = str(u.get("url") or "")
            scheme = str(u.get("scheme") or "")
            hostname = str(u.get("hostname") or "")
            registered = str(u.get("registered_domain") or "")
            host_l = hostname.lower()
            reg_l = registered.lower()
            is_google_form_host = bool(
                host_l
                and (host_l in GOOGLE_FORM_DOMAINS or reg_l in GOOGLE_FORM_DOMAINS)
            )
            is_third_party = bool(
                host_l
                and any(
                    host_l == p or host_l.endswith(f".{p}") or reg_l == p
                    for p in tp_set
                )
            )
            platform_owner = (
                "Google Forms (Google LLC)" if is_google_form_host else None
            )
            is_institutional_kb_domain = bool(
                matched_institutions
                and any(
                    host_l == d or host_l.endswith(f".{d}") or reg_l == d
                    for d in official_domains
                )
            )
            flags = [
                str(f)
                for f in u.get("lexical_flags", [])
                if str(f) not in INFORMATIONAL_URL_FLAGS
            ]
            https_status = (
                "HTTPS"
                if scheme == "https"
                else "INSECURE_HTTP"
                if scheme == "http"
                else "MISSING_SCHEME"
            )
            suspicious_hostname_patterns = [
                f
                for f in flags
                if f.startswith(
                    (
                        "SUSPICIOUS_TLD",
                        "HIGH_HOSTNAME_ENTROPY",
                        "MODERATE_HOSTNAME_ENTROPY",
                        "EXCESSIVE_SUBDOMAINS",
                        "SUBDOMAIN_DOMAIN_SPOOF",
                        "RAW_IP_URL",
                        "AT_SYMBOL_REDIRECT",
                        "UNENCRYPTED_HTTP_AUTH_PATH",
                        "INSECURE_HTTP_SCHEME",
                    )
                )
            ]
            brand_indicators = [
                f
                for f in flags
                if f.startswith(("BRAND_IMPERSONATION", "SUBDOMAIN_DOMAIN_SPOOF"))
            ]
            if (
                is_mismatch
                and matched_entities
                and registered
                and registered not in official_domains
                and not is_third_party
            ):
                brand_indicators.append(
                    f"Brand/institution mismatch vs {', '.join(matched_entities)}"
                )

            shortener_indicators: List[str] = []
            if host_l in SHORTENER_DOMAINS or reg_l in SHORTENER_DOMAINS:
                shortener_indicators.append(f"SHORTENED_URL_DOMAIN ({host_l})")
                redirect_status = "SHORTENER_DETECTED_NOT_FOLLOWED"
            elif any(f.startswith("AT_SYMBOL_REDIRECT") for f in flags):
                shortener_indicators.append("AT_SYMBOL_REDIRECT_SYNTAX")
                redirect_status = "AT_REDIRECT_SYNTAX_NOT_FOLLOWED"
            else:
                redirect_status = "NOT_FOLLOWED"

            is_official_https = bool(u.get("is_official") and scheme == "https")
            url_class = str(u.get("url_classification") or "UNKNOWN")
            threat_status = str(u.get("threat_intel_status") or "NO_EXTERNAL_THREAT_INTEL_MATCH")
            reputation = str(u.get("reputation") or "INSUFFICIENT_REPUTATION_DATA")

            if is_official_https and is_institutional_kb_domain:
                domain_category = "OFFICIAL_COLLEGE_DOMAIN"
                v_note = (
                    f"Hostname '{hostname}' matches KavachNet verified official college/institution domain ({registered}) over HTTPS."
                )
            elif is_official_https:
                domain_category = "VERIFIED_OFFICIAL_DOMAIN"
                v_note = (
                    f"Hostname '{hostname}' matches KavachNet verified official HTTPS allowlist ({registered}); live destination page was not fetched."
                )
            elif is_google_form_host and url_class not in ("MALICIOUS",):
                domain_category = "THIRD_PARTY_REGISTRATION_PLATFORM"
                v_note = (
                    f"Platform domain '{registered or host_l}' belongs to Google Forms (Google LLC), a third-party user-created form hosting platform. Platform ownership is distinct from institutional authorization — confirm the form organizer independently."
                )
            elif is_third_party and url_class not in ("MALICIOUS",):
                domain_category = "THIRD_PARTY_REGISTRATION_PLATFORM"
                v_note = (
                    f"Domain '{registered or host_l}' is a recognized third-party registration/event platform, not an official college-owned domain. Not classified as fraudulent by domain alone, but institutional authorization requires independent confirmation."
                )
            elif url_class == "MALICIOUS":
                domain_category = "SUSPICIOUS_IMPERSONATION_DOMAIN"
                v_note = (
                    f"Confirmed high-risk phishing/impersonation structure on '{hostname or exact_url}'; do not trust without independent official verification."
                )
            elif url_class == "SUSPICIOUS":
                domain_category = "SUSPICIOUS_DOMAIN"
                v_note = (
                    f"Structural or transport anomaly detected on '{hostname or exact_url}' ({reputation}); ownership could not be verified."
                )
            else:
                domain_category = "UNVERIFIED_EXTERNAL_DOMAIN"
                v_note = (
                    f"Domain ownership and live reputation for '{hostname or exact_url}' could not be verified offline ({reputation}); UNKNOWN is never treated as SAFE."
                )

            evidence.append(
                {
                    "exact_url": exact_url,
                    "hostname": hostname or None,
                    "registered_domain": registered or None,
                    "domain_category": domain_category,
                    "platform_owner": platform_owner,
                    "https_status": https_status,
                    "suspicious_hostname_patterns": suspicious_hostname_patterns,
                    "brand_impersonation_indicators": list(dict.fromkeys(brand_indicators)),
                    "shortener_or_redirect_indicators": shortener_indicators,
                    "redirect_followed": False,
                    "redirect_status": redirect_status,
                    "threat_intel_result": f"{threat_status} ({reputation})",
                    "ownership_reputation_verified": is_official_https,
                    "url_classification": url_class,
                    "risk_score": float(u.get("risk_score", 0.0)),
                    "verification_note": v_note,
                }
            )

        return evidence

    def _compute_image_forensics(
        self,
        image_bytes: bytes,
        bgr_img: Any,
        visual_signature: str,
        qr_visual_status: str,
    ) -> Dict[str, Any]:
        """Runs deterministic SHA-256 integrity + non-blocking ELA signal checks."""
        sha256_hex = hashlib.sha256(image_bytes).hexdigest()
        h, w = bgr_img.shape[:2]
        ela_status = "UNAVAILABLE"
        ela_score: Optional[float] = None
        tampering_prob: Optional[float] = None
        hotspot_count = 0
        manipulation_indicators: List[str] = []

        try:
            ela_score, tampering_prob, _, regions, _ = self.ela_engine._compute_ela(
                image_bytes
            )
            ela_status = "COMPUTED"
            hotspot_count = len(regions or [])
            if ela_score >= 55.0 and hotspot_count >= 2:
                manipulation_indicators.append(
                    f"Localized JPEG ELA residual variance (score {ela_score:.1f}/100 across {hotspot_count} zones) — heuristic signal only, requires visual inspection."
                )
        except Exception as exc:
            ela_status = f"UNAVAILABLE ({type(exc).__name__})"

        return {
            "image_integrity_status": "VERIFIED_READABLE",
            "sha256_hash": sha256_hex,
            "visual_signature": visual_signature,
            "dimensions": {"width": int(w), "height": int(h)},
            "ela_status": ela_status,
            "ela_anomaly_score": ela_score,
            "tampering_probability": tampering_prob,
            "ela_hotspot_count": hotspot_count,
            "manipulation_indicators": manipulation_indicators,
            "qr_visual_detection": qr_visual_status,
            "forensic_note": (
                "SHA-256 image hash verified for readable bytes; ELA measures JPEG recompression variance (heuristic signal only, not standalone proof of tampering)."
            ),
        }

    @staticmethod
    def _strip_safety_warnings_from_text(text: str) -> str:
        """Removes verified prohibition/safety disclaimer spans before scam phrase matching."""
        if not text:
            return ""
        clauses = [
            c.strip()
            for c in re.split(r"(?<=[.!?])\s+|\n+|;", text)
            if c.strip()
        ]
        kept: List[str] = []
        for clause in clauses:
            residual = _SAFETY_WARNING_RE.sub(" ", clause).strip()
            if residual:
                kept.append(residual)
        return "\n".join(kept)

    def _analyze_ocr_evidence(
        self,
        extracted_text: str,
        context_text: str,
        ocr_status: str,
        ocr_note: str,
    ) -> Tuple[Dict[str, Any], List[str], float, str]:
        """Analyzes OCR/context text with safety-disclaimer awareness."""
        analysis_text = "\n".join(
            part for part in (extracted_text.strip(), context_text.strip()) if part
        ).strip()
        text_without_urls = re.sub(
            r"https?://\S+|www\.\S+", " ", analysis_text, flags=re.IGNORECASE
        ).strip()

        intent = _analyze_credential_intent(text_without_urls)
        safety_disclaimers = list(intent.get("safety_warning_phrases", []))
        active_cred_hits = list(intent.get("cred_hits", []))
        active_otp_hits = list(intent.get("otp_hits", []))
        active_upi_pin_hits = list(intent.get("upi_pin_hits", []))

        residual_text = self._strip_safety_warnings_from_text(analysis_text)
        low_residual = residual_text.lower()

        kw_hits: List[str] = []
        kw_weight = 0.0
        cred_guarded_phrases = {"upi pin", "enter pin", "share otp", "enter otp"}
        for phrase, weight, desc in EXPLICIT_SCAM_PATTERNS:
            if phrase in cred_guarded_phrases:
                continue
            if phrase in low_residual:
                kw_hits.append(desc)
                kw_weight += weight

        for hit in active_otp_hits:
            kw_hits.append(f"OTP solicitation ({hit})")
            kw_weight += 0.42
        for hit in active_upi_pin_hits:
            kw_hits.append(f"UPI PIN solicitation ({hit})")
            kw_weight += 0.45
        for hit in active_cred_hits:
            if hit not in active_otp_hits and hit not in active_upi_pin_hits:
                kw_hits.append(f"Credential request ({hit})")
                kw_weight += 0.38

        suspicious_phrases = list(
            dict.fromkeys(
                [
                    *[phrase for phrase, _, _ in EXPLICIT_SCAM_PATTERNS if phrase not in cred_guarded_phrases and phrase in low_residual],
                    *active_otp_hits,
                    *active_upi_pin_hits,
                    *active_cred_hits,
                ]
            )
        )
        kw_score = min(0.95, round(kw_weight, 4))

        if ocr_status != "SUCCESS":
            text_indicators = [
                {
                    "indicator": "OCR Text Inspection",
                    "status": "UNKNOWN",
                    "evidence": ocr_note,
                    "explanation": "Text-based image analysis is incomplete because OCR did not succeed.",
                }
            ]
        else:
            cred_all = list(dict.fromkeys(active_cred_hits + active_otp_hits + active_upi_pin_hits))
            text_indicators = [
                {
                    "indicator": "Credential / OTP / UPI PIN Solicitation",
                    "status": "DETECTED" if cred_all else "NOT_DETECTED",
                    "evidence": "; ".join(cred_all) if cred_all else "No active solicitation phrase found in extracted text.",
                    "explanation": (
                        "Active request for credentials, OTP, or UPI PIN detected."
                        if cred_all
                        else "No credential or OTP request detected."
                    ),
                },
                {
                    "indicator": "Safety Warning Disclaimer",
                    "status": "DETECTED" if safety_disclaimers else "NOT_DETECTED",
                    "evidence": "; ".join(safety_disclaimers) if safety_disclaimers else "No anti-sharing safety disclaimer present in extracted text.",
                    "explanation": (
                        "Genuine anti-sharing safety warning detected; prohibited terms inside warnings are never counted as scam threats."
                        if safety_disclaimers
                        else "No safety disclaimer found in extracted text."
                    ),
                },
                {
                    "indicator": "Scam Lure / Upfront Fee Phrases",
                    "status": "DETECTED" if kw_hits else "NOT_DETECTED",
                    "evidence": "; ".join(suspicious_phrases[:5]) if suspicious_phrases else "No scam coercion or upfront fee phrasing detected.",
                    "explanation": (
                        "Coercive, fee-demand, or remote-access scam triggers found in extracted text."
                        if kw_hits
                        else "No scam coercion or upfront fee wording detected."
                    ),
                },
            ]

        ocr_evidence = {
            "ocr_status": ocr_status,
            "text_analysis_complete": ocr_status == "SUCCESS",
            "extracted_text": extracted_text,
            "ocr_note": ocr_note,
            "suspicious_phrases": suspicious_phrases,
            "safety_disclaimers": safety_disclaimers,
            "text_indicators": text_indicators,
        }
        return ocr_evidence, list(dict.fromkeys(kw_hits)), kw_score, residual_text

    @staticmethod
    def _extract_institution_names(
        non_url_text: str,
        matched_institutions: List[Dict[str, Any]],
    ) -> List[str]:
        """Deterministically extracts institution names from OCR/context text + KB matches."""
        extracted: List[str] = []
        for entry in matched_institutions:
            nm = str(entry.get("name") or "").strip()
            if nm and nm not in extracted:
                extracted.append(nm)
        if non_url_text:
            for pattern in (INSTITUTION_NAME_REGEX, IIT_NIT_REGEX):
                for match in pattern.finditer(non_url_text):
                    candidate = " ".join(match.group(1).split()).strip(" .,:;")
                    if (
                        candidate
                        and len(candidate) >= 5
                        and candidate.lower() not in {x.lower() for x in extracted}
                    ):
                        extracted.append(candidate)
        return extracted

    def _retrieve_company_check(
        self,
        non_url_text: str,
        combined_payload: str,
        qr_items: List[Dict[str, Any]],
        urls: List[str],
        upi_ids: List[str],
        url_analyses: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[Dict[str, Any], float, bool]:
        """RAG-style lookup against company_verification_kb.json (companies + institutions + third-party platforms)."""
        kb = self._load_company_kb()
        companies = kb.get("companies", [])
        institutions = kb.get("institutions", [])
        third_party_platforms = frozenset(
            str(x).lower() for x in kb.get("trusted_third_party_platforms", [])
        ) or DEFAULT_THIRD_PARTY_PLATFORMS
        source_name = str(kb.get("source_name") or "KavachNet Verified Registry KB")
        source_updated_at = str(kb.get("source_updated_at") or "2026-12-13")
        source_doc_label = f"{source_name} (company_verification_kb.json)"
        pattern_map = {
            str(p.get("id")): p for p in kb.get("linkedin_scam_patterns", [])
        }
        low_text = non_url_text.lower()
        low_full = combined_payload.lower()

        brand_flags_in_urls = {
            flag.split("(", 1)[-1].rstrip(")").strip().lower()
            for u in (url_analyses or [])
            for flag in u.get("lexical_flags", [])
            if str(flag).startswith("BRAND_IMPERSONATION")
        }

        extracted_hosts: List[Tuple[str, str, str]] = []
        for raw_u in urls:
            candidate = raw_u if "://" in raw_u else f"https://{raw_u}"
            parsed = urlparse(candidate)
            host = (parsed.hostname or "").lower()
            scheme = (parsed.scheme or "https").lower()
            if host and "." in host:
                reg = _split_domain_parts(host)["registered_domain"]
                extracted_hosts.append((host, reg, scheme))

        matched_companies_entries: List[Dict[str, Any]] = []
        for entry in companies:
            aliases = [str(a).lower() for a in entry.get("aliases", [])]
            matched_alias = False
            for alias in aliases:
                if not alias:
                    continue
                if alias in brand_flags_in_urls:
                    matched_alias = True
                    break
                if alias == "google":
                    # Do NOT match "Google" as a claimed hiring brand unless text explicitly makes a non-Google-Forms Google claim
                    if re.search(r"\bgoogle\b(?!\s+forms?\b)", low_text):
                        matched_alias = True
                        break
                elif re.search(rf"\b{re.escape(alias)}\b", low_text):
                    matched_alias = True
                    break
            if matched_alias:
                matched_companies_entries.append(entry)

        matched_institution_entries: List[Dict[str, Any]] = []
        for entry in institutions:
            aliases = [str(a).lower() for a in entry.get("aliases", [])]
            inst_domains = [str(d).lower() for d in entry.get("official_domains", [])]
            matched_inst = False
            for alias in aliases:
                if not alias:
                    continue
                if alias in brand_flags_in_urls or re.search(
                    rf"\b{re.escape(alias)}\b", low_text
                ):
                    matched_inst = True
                    break
            if not matched_inst and extracted_hosts:
                for host, reg, _ in extracted_hosts:
                    if any(
                        host == d or host.endswith(f".{d}") or reg == d
                        for d in inst_domains
                    ):
                        matched_inst = True
                        break
            if matched_inst:
                matched_institution_entries.append(entry)

        institutional_context_types = [
            ctx
            for ctx, kws in INSTITUTIONAL_CONTEXT_KEYWORDS.items()
            if any(re.search(rf"\b{re.escape(kw)}\b", low_text) for kw in kws)
        ]
        extracted_institutions = self._extract_institution_names(
            non_url_text, matched_institution_entries
        )

        is_third_party_present = any(
            scheme == "https"
            and any(host == p or host.endswith(f".{p}") or reg == p for p in third_party_platforms)
            for host, reg, scheme in extracted_hosts
        )

        is_hiring_post = any(
            k in low_text
            for k in (
                "hiring",
                "internship",
                "job opening",
                "apply now",
                "shortlisted",
                "comment interested",
                "linkedin",
                "fresher",
                "sde intern",
                "off-campus",
                "off campus",
            )
        )
        is_official_or_college_claim = bool(
            institutional_context_types
            or extracted_institutions
            or is_third_party_present
            or any(k in low_text for k in (*COLLEGE_NOTICE_HINTS, *OFFICIAL_CLAIM_HINTS))
        )

        matched_entries = matched_companies_entries + matched_institution_entries
        if not matched_entries and not is_hiring_post and not is_official_or_college_claim:
            return (
                {
                    "matched": False,
                    "claim_detected": False,
                    "claim_checked": "No company, college, recruitment, or official claim detected.",
                    "source_document": source_doc_label,
                    "source_freshness": source_updated_at,
                    "claim_support_status": "NOT_APPLICABLE",
                    "matched_companies": [],
                    "matched_institutions": [],
                    "extracted_institutions": [],
                    "institutional_context_types": [],
                    "official_domains": [],
                    "link_alignment": "NOT_APPLICABLE",
                    "matched_scam_rules": [],
                    "retrieved_notes": [],
                    "check_steps": [],
                    "institutional_verification": {
                        "is_institutional_context": False,
                        "context_types": [],
                        "extracted_institutions": [],
                        "verified_institutions": [],
                        "claim_detected": "",
                        "ownership_status": "NOT_APPLICABLE",
                        "verification_source": source_doc_label,
                        "source_freshness": source_updated_at,
                        "claim_support_status": "NOT_APPLICABLE",
                        "evidence": [],
                        "limitations": [],
                    },
                },
                0.0,
                False,
            )

        official_domains: List[str] = []
        retrieved_notes: List[str] = []
        check_steps: List[str] = []
        matched_companies: List[str] = [str(e["name"]) for e in matched_companies_entries]
        matched_institutions: List[str] = [str(e["name"]) for e in matched_institution_entries]
        for entry in matched_entries:
            for d in entry.get("official_domains", []):
                if d not in official_domains:
                    official_domains.append(str(d))
            # Do not inject big-tech hiring channel notes (e.g., Google Careers) unless hiring/recruitment text or impersonation exists
            entry_is_company = entry in matched_companies_entries
            if not entry_is_company or is_hiring_post or any(
                a.lower() in brand_flags_in_urls for a in entry.get("aliases", [])
            ):
                note = str(entry.get("official_channel_note", "")).strip()
                if note and note not in retrieved_notes:
                    retrieved_notes.append(note)
                for step in entry.get("check_steps", []):
                    if step not in check_steps:
                        check_steps.append(str(step))

        has_upi_qr = any(q["type"] == "upi" for q in qr_items)
        has_shortener = any(
            h in SHORTENER_DOMAINS or reg in SHORTENER_DOMAINS
            for h, reg, _ in extracted_hosts
        )
        has_google_form = any(
            h in GOOGLE_FORM_DOMAINS or reg in GOOGLE_FORM_DOMAINS
            for h, reg, _ in extracted_hosts
        )

        is_institutional_context = bool(
            matched_institution_entries
            or institutional_context_types
            or extracted_institutions
        ) and not matched_companies_entries

        official_match = False
        third_party_match = False
        mismatch_found = False
        mismatched_domains: List[str] = []
        unlisted_academic_domain = False

        google_claimed_explicitly = any(
            str(e.get("name", "")).lower() == "google" for e in matched_companies_entries
        )
        other_big_tech_companies = [
            e for e in matched_companies_entries if str(e.get("name", "")).lower() != "google"
        ]
        for host, reg, scheme in extracted_hosts:
            is_google_form_h = host in GOOGLE_FORM_DOMAINS or reg in GOOGLE_FORM_DOMAINS
            is_tp_host = scheme == "https" and any(
                host == p or host.endswith(f".{p}") or reg == p
                for p in third_party_platforms
            )
            is_official_host = bool(
                official_domains
                and any(
                    host == d or host.endswith(f".{d}") or reg == d
                    for d in official_domains
                )
            )
            is_general_allowlisted = bool(
                scheme == "https"
                and any(
                    host == d or host.endswith(f".{d}") or reg == d
                    for d in ALLOWLISTED_DOMAINS
                )
            )
            if is_official_host:
                official_match = True
            elif is_google_form_h and scheme == "https":
                # forms.gle / docs.google.com is owned by Google Forms (never a Google brand mismatch)
                third_party_match = True
            elif is_tp_host and (is_institutional_context or not matched_companies_entries):
                third_party_match = True
            elif is_general_allowlisted:
                # An independent allowlisted domain (e.g. www.google.com alongside a college Google Form QR) is not an impersonation domain
                pass
            elif official_domains:
                mismatch_found = True
                mismatched_domains.append(reg or host)
            elif host.endswith((".ac.in", ".edu.in", ".edu")):
                unlisted_academic_domain = True

        if matched_entries and has_upi_qr:
            mismatch_found = True

        matched_rules: List[str] = []
        rag_risk = 0.0

        if has_shortener:
            matched_rules.append("shortened_redirect_link")
            rag_risk = max(rag_risk, 0.72)
        if has_google_form and is_hiring_post and (other_big_tech_companies or google_claimed_explicitly) and not is_institutional_context:
            matched_rules.append("google_forms_big_tech_lure")
            rag_risk = max(rag_risk, 0.76)
        if any(
            k in low_full
            for k in (
                "whatsapp group",
                "join whatsapp",
                "telegram",
                "comment interested",
                "add friends",
                "bring friends",
            )
        ):
            matched_rules.append("whatsapp_telegram_funnel")
            rag_risk = max(rag_risk, 0.72)
        if any(
            k in low_full
            for k in (
                "registration fee",
                "training fee",
                "processing fee",
                "onboarding fee",
                "security deposit",
                "certificate fee",
                "laptop fee",
            )
        ):
            matched_rules.append("upfront_fee_or_training_deposit")
            rag_risk = max(rag_risk, 0.85)
        if mismatch_found:
            matched_rules.append("brand_domain_qr_mismatch")
            rag_risk = max(rag_risk, 0.82)

        for rule_id in matched_rules:
            rule = pattern_map.get(rule_id)
            if rule and rule.get("note"):
                rn = str(rule["note"])
                if rn not in retrieved_notes:
                    retrieved_notes.append(rn)

        has_any_allowlisted_url = bool(url_analyses) and all(
            bool(u.get("is_official") and u.get("scheme") == "https")
            for u in (url_analyses or [])
        )

        matched_entity_names = matched_institutions or matched_companies
        if mismatch_found or matched_rules:
            link_alignment = "MISMATCH" if mismatch_found else "UNVERIFIED_NO_OFFICIAL_LINK"
            claim_support_status = "CONTRADICTS"
            if mismatch_found and mismatched_domains and matched_entity_names:
                retrieved_notes.insert(
                    0,
                    f"Brand/Institution mismatch: references {', '.join(matched_entity_names)} while link points to '{mismatched_domains[0]}' instead of {', '.join(official_domains[:2])}.",
                )
        elif (official_match or has_any_allowlisted_url) and not has_upi_qr and not third_party_match:
            link_alignment = "VERIFIED_OFFICIAL"
            claim_support_status = "SUPPORTS"
        elif third_party_match and not mismatch_found and not matched_rules:
            link_alignment = "THIRD_PARTY_REGISTRATION_PLATFORM"
            claim_support_status = "DOES_NOT_ESTABLISH"
            retrieved_notes.append(
                "QR resolves to a recognized third-party registration platform (not a college-owned domain). Third-party event/form platforms are NOT classified as fraudulent by domain alone, though institutional sponsorship requires confirmation on the official college portal."
            )
        else:
            link_alignment = "UNVERIFIED_NO_OFFICIAL_LINK"
            claim_support_status = "DOES_NOT_ESTABLISH"
            if unlisted_academic_domain:
                retrieved_notes.append(
                    "URL uses an academic TLD (.ac.in/.edu.in/.edu), but this institution is not in KavachNet Verified Registry KB — verify independently via official college directories."
                )
            elif not matched_entries:
                retrieved_notes.append(
                    "Claim references an institution, recruitment, or official announcement without a verified KB match or official HTTPS domain; authenticity cannot be established automatically."
                )

        has_official_allowlist = (
            claim_support_status == "SUPPORTS" and not matched_rules and not has_upi_qr
        )

        if matched_institutions:
            claim_checked = f"{', '.join(matched_institutions)} institutional QR / official portal claim"
        elif matched_companies:
            claim_checked = f"{', '.join(matched_companies)} brand / official channel claim"
        elif extracted_institutions:
            claim_checked = f"{', '.join(extracted_institutions)} institutional / campus claim"
        elif is_hiring_post:
            claim_checked = "Recruitment / job or internship offer claim"
        else:
            first_line = next(
                (ln.strip() for ln in non_url_text.splitlines() if ln.strip()),
                "Official / campus announcement claim",
            )
            claim_checked = first_line[:110]

        if not check_steps and (is_hiring_post or is_official_or_college_claim):
            check_steps = [
                "Search the institution or company's official portal directly rather than trusting unverified posters.",
                "If a third-party registration link (Unstop, Devfolio, Eventbrite, Google Forms) is used for a college event, verify the link from a verified faculty/club announcement before submitting details or paying fees.",
            ]

        inst_ownership_status = (
            "IMPERSONATION_MISMATCH"
            if (mismatch_found or matched_rules)
            else "OFFICIAL_COLLEGE_DOMAIN"
            if (claim_support_status == "SUPPORTS" and (matched_institution_entries or institutional_context_types or extracted_institutions))
            else "THIRD_PARTY_REGISTRATION_PLATFORM"
            if link_alignment == "THIRD_PARTY_REGISTRATION_PLATFORM"
            else "UNVERIFIED_OR_UNKNOWN"
            if (matched_institution_entries or institutional_context_types or extracted_institutions or unlisted_academic_domain)
            else "NOT_APPLICABLE"
        )
        inst_limitations: List[str] = []
        if inst_ownership_status == "THIRD_PARTY_REGISTRATION_PLATFORM":
            inst_limitations.append(
                "Hosted on a third-party registration platform rather than a college-owned domain; association with the claimed institution cannot be verified from the URL alone."
            )
        elif inst_ownership_status == "UNVERIFIED_OR_UNKNOWN":
            inst_limitations.append(
                "Institutional ownership/affiliation could not be verified in KavachNet Verified Registry KB."
            )
        elif inst_ownership_status == "OFFICIAL_COLLEGE_DOMAIN":
            inst_limitations.append(
                "Verified against KavachNet institutional domain KB; live webpage content was not fetched offline."
            )

        institutional_verification = {
            "is_institutional_context": bool(
                matched_institution_entries
                or institutional_context_types
                or extracted_institutions
                or unlisted_academic_domain
            ),
            "context_types": institutional_context_types,
            "extracted_institutions": extracted_institutions,
            "verified_institutions": matched_institutions if claim_support_status == "SUPPORTS" else [],
            "claim_detected": claim_checked,
            "ownership_status": inst_ownership_status,
            "verification_source": (
                source_doc_label
                if matched_entries or matched_rules
                else f"{source_doc_label} (no verified institutional match)"
            ),
            "source_freshness": source_updated_at if (matched_entries or matched_rules) else None,
            "claim_support_status": claim_support_status,
            "evidence": retrieved_notes[:3],
            "limitations": inst_limitations,
        }

        return (
            {
                "matched": True,
                "claim_detected": True,
                "claim_checked": claim_checked,
                "source_document": (
                    source_doc_label
                    if matched_entries or matched_rules
                    else f"{source_doc_label} (no verified organization match)"
                ),
                "source_freshness": source_updated_at if (matched_entries or matched_rules) else None,
                "claim_support_status": claim_support_status,
                "matched_companies": matched_companies,
                "matched_institutions": matched_institutions,
                "extracted_institutions": extracted_institutions,
                "institutional_context_types": institutional_context_types,
                "official_domains": official_domains,
                "link_alignment": link_alignment,
                "matched_scam_rules": matched_rules,
                "retrieved_notes": retrieved_notes[:4],
                "check_steps": check_steps[:4],
                "institutional_verification": institutional_verification,
            },
            rag_risk,
            has_official_allowlist,
        )

    def analyze(
        self,
        image_bytes: Optional[bytes] = None,
        file_name: str = "uploaded_image.png",
        context_text: str = "",
    ) -> Dict[str, Any]:
        kb = self._load_company_kb()
        source_doc_label = f"{kb.get('source_name') or 'KavachNet Verified Registry KB'} (company_verification_kb.json)"
        source_freshness = str(kb.get("source_updated_at") or "2026-12-13")
        third_party_platforms = frozenset(
            str(x).lower() for x in kb.get("trusted_third_party_platforms", [])
        ) or DEFAULT_THIRD_PARTY_PLATFORMS
        empty_company_check = {
            "matched": False,
            "claim_detected": False,
            "claim_checked": "No company, college, recruitment, or official claim detected.",
            "source_document": source_doc_label,
            "source_freshness": source_freshness,
            "claim_support_status": "NOT_APPLICABLE",
            "matched_companies": [],
            "matched_institutions": [],
            "extracted_institutions": [],
            "institutional_context_types": [],
            "official_domains": [],
            "link_alignment": "NOT_APPLICABLE",
            "matched_scam_rules": [],
            "retrieved_notes": [],
            "check_steps": [],
            "institutional_verification": {
                "is_institutional_context": False,
                "context_types": [],
                "extracted_institutions": [],
                "verified_institutions": [],
                "claim_detected": "",
                "ownership_status": "NOT_APPLICABLE",
                "verification_source": source_doc_label,
                "source_freshness": source_freshness,
                "claim_support_status": "NOT_APPLICABLE",
                "evidence": [],
                "limitations": [],
            },
        }

        if not image_bytes:
            missing_empty = [
                "No image file bytes received; QR decoding, OCR text extraction, and image forensics did not run."
            ]
            dos = ["Upload a valid .png, .jpg, .jpeg, or .webp screenshot or QR image to analyze."]
            donts = ["Never scan unknown QR codes or enter your UPI PIN to receive money."]
            return {
                "file_name": file_name,
                "verdict": "NEEDS_CONTEXT",
                "ml_verdict": "LOW_CONFIDENCE",
                "confidence": 0.0,
                "risk_score": 0.0,
                "scam_probability": 0.0,
                "detected_trap_type": "no_image_provided",
                "qr_codes": [],
                "qr_evidence": {
                    "qr_detection_status": "NOT_DETECTED",
                    "qr_count": 0,
                    "decoded_count": 0,
                    "total_detected_count": 0,
                    "undecodable_count": 0,
                    "items": [],
                    "verification_note": "No image provided.",
                },
                "url_evidence": [],
                "extracted_text": "",
                "ocr_status": "FAILED",
                "ocr_note": "No image file received.",
                "ocr_evidence": {
                    "ocr_status": "FAILED",
                    "text_analysis_complete": False,
                    "extracted_text": "",
                    "ocr_note": "No image file received.",
                    "suspicious_phrases": [],
                    "safety_disclaimers": [],
                    "text_indicators": [],
                },
                "image_forensics": {
                    "image_integrity_status": "EMPTY_INPUT",
                    "sha256_hash": "",
                    "visual_signature": "",
                    "dimensions": None,
                    "ela_status": "SKIPPED_INVALID_IMAGE",
                    "ela_anomaly_score": None,
                    "tampering_probability": None,
                    "ela_hotspot_count": 0,
                    "manipulation_indicators": [],
                    "qr_visual_detection": "NOT_RUN",
                    "forensic_note": "No image bytes available for integrity hashing or ELA.",
                },
                "evidence_items": [],
                "verdict_explanation": {
                    "final_verdict": "NEEDS_CONTEXT",
                    "risk_score": 0.0,
                    "confidence": 0.0,
                    "top_evidence": [],
                    "missing_information": missing_empty,
                    "why_selected": "Analysis could not proceed because no image file was uploaded.",
                    "recommended_actions": {"dos": dos, "donts": donts},
                },
                "ml_classification": {
                    "ml_verdict": "LOW_CONFIDENCE",
                    "scam_probability": 0.0,
                    "training_sample_similarity": None,
                    "training_sample_label": None,
                    "similarity_is_proof": False,
                    "detected_trap_type": "no_image_provided",
                    "model_version": "url-matter-ml-v3",
                    "updated_model_used": False,
                },
                "verification_result": {
                    "official_source_verified": False,
                    "claim_support_status": "NOT_APPLICABLE",
                    "link_alignment": "NOT_APPLICABLE",
                    "url_verification_status": "NO_URL_PRESENT",
                    "ocr_status": "FAILED",
                    "limitation": "No image provided; verification could not run.",
                },
                "reasons": missing_empty,
                "company_check": empty_company_check,
                "institutional_verification": empty_company_check["institutional_verification"],
                "upi_vpa": None,
                "urls": [],
                "upi_ids": [],
                "phones": [],
                "top_learned_signals": [],
                "visual_signature": "",
                "trainable_payload": "",
                "metrics": None,
                "dos": dos,
                "donts": donts,
            }

        bgr_img = self._decode_image(image_bytes)
        if bgr_img is None:
            sha_corrupt = hashlib.sha256(image_bytes).hexdigest()
            missing_corrupt = [
                "Uploaded bytes could not be decoded as a readable image; QR decoding and OCR failed."
            ]
            dos = ["Upload a clear, uncorrupted PNG, JPG, or WEBP image file."]
            donts = ["Do not trust unreadable or corrupted payment confirmation files."]
            return {
                "file_name": file_name,
                "verdict": "NEEDS_CONTEXT",
                "ml_verdict": "LOW_CONFIDENCE",
                "confidence": 0.05,
                "risk_score": 0.0,
                "scam_probability": 0.0,
                "detected_trap_type": "invalid_image",
                "qr_codes": [],
                "qr_evidence": {
                    "qr_detection_status": "NOT_DETECTED",
                    "qr_count": 0,
                    "decoded_count": 0,
                    "total_detected_count": 0,
                    "undecodable_count": 0,
                    "items": [],
                    "verification_note": "Image bytes could not be decoded.",
                },
                "url_evidence": [],
                "extracted_text": "",
                "ocr_status": "FAILED",
                "ocr_note": "Unsupported or corrupted image file.",
                "ocr_evidence": {
                    "ocr_status": "FAILED",
                    "text_analysis_complete": False,
                    "extracted_text": "",
                    "ocr_note": "Unsupported or corrupted image file.",
                    "suspicious_phrases": [],
                    "safety_disclaimers": [],
                    "text_indicators": [],
                },
                "image_forensics": {
                    "image_integrity_status": "CORRUPT_OR_UNSUPPORTED",
                    "sha256_hash": sha_corrupt,
                    "visual_signature": f"vis_{sha_corrupt[:16]}",
                    "dimensions": None,
                    "ela_status": "SKIPPED_INVALID_IMAGE",
                    "ela_anomaly_score": None,
                    "tampering_probability": None,
                    "ela_hotspot_count": 0,
                    "manipulation_indicators": ["Image failed OpenCV/Pillow decoding."],
                    "qr_visual_detection": "NOT_RUN",
                    "forensic_note": "Computed SHA-256 hash of raw bytes, but image decoding failed.",
                },
                "evidence_items": [
                    {
                        "indicator": "Image Decoding",
                        "status": "UNKNOWN",
                        "evidence": "Unsupported or corrupted image bytes.",
                        "explanation": "Could not decode image for QR or OCR inspection.",
                    }
                ],
                "verdict_explanation": {
                    "final_verdict": "NEEDS_CONTEXT",
                    "risk_score": 0.0,
                    "confidence": 0.05,
                    "top_evidence": [],
                    "missing_information": missing_corrupt,
                    "why_selected": "Assigned NEEDS_CONTEXT because uploaded image could not be decoded.",
                    "recommended_actions": {"dos": dos, "donts": donts},
                },
                "ml_classification": {
                    "ml_verdict": "LOW_CONFIDENCE",
                    "scam_probability": 0.0,
                    "training_sample_similarity": None,
                    "training_sample_label": None,
                    "similarity_is_proof": False,
                    "detected_trap_type": "invalid_image",
                    "model_version": "url-matter-ml-v3",
                    "updated_model_used": False,
                },
                "verification_result": {
                    "official_source_verified": False,
                    "claim_support_status": "NOT_APPLICABLE",
                    "link_alignment": "NOT_APPLICABLE",
                    "url_verification_status": "NO_URL_PRESENT",
                    "ocr_status": "FAILED",
                    "limitation": "Corrupt or unsupported image; verification could not run.",
                },
                "reasons": [
                    "Could not decode image bytes. Please upload a valid PNG, JPG, or WEBP file."
                ],
                "company_check": empty_company_check,
                "institutional_verification": empty_company_check["institutional_verification"],
                "upi_vpa": None,
                "urls": [],
                "upi_ids": [],
                "phones": [],
                "top_learned_signals": [],
                "visual_signature": f"vis_{sha_corrupt[:16]}",
                "trainable_payload": "",
                "metrics": None,
                "dos": dos,
                "donts": donts,
            }

        raw_qrs, undecodable_count, qr_visual_status = self._detect_qr_with_status(bgr_img)
        (
            qr_items,
            qr_evidence,
            primary_vpa,
            qr_upis,
            upi_bonus,
            qr_urls,
            qr_url_analyses,
        ) = self._classify_qr_items(raw_qrs, undecodable_count=undecodable_count)

        extracted_text, ocr_note, ocr_status = self._extract_text_bounded(bgr_img)
        if extracted_text:
            # Repair common tiny-font OCR splits/missing colons in URLs deterministically
            extracted_text = re.sub(
                r"\b(https?)//", r"\1://", extracted_text, flags=re.IGNORECASE
            )
            extracted_text = re.sub(
                r"(https?://[a-zA-Z0-9-]+)\s+([a-zA-Z0-9-]+\.(?:com|in|org|net|jobs|gov|edu|io|co|gle|xyz|top|ly|me|dev|sbi))",
                r"\1\2",
                extracted_text,
                flags=re.IGNORECASE,
            )

        parts: List[str] = []
        if raw_qrs:
            parts.append(" ".join(raw_qrs))
        if extracted_text:
            parts.append(extracted_text)
        if context_text and context_text.strip():
            parts.append(context_text.strip())

        combined_payload = "\n".join(p for p in parts if p).strip()
        normalized_sig_text = normalize_matter_payload(combined_payload)
        sig_hash = hashlib.sha256(
            (normalized_sig_text.encode("utf-8") if normalized_sig_text else image_bytes)
        ).hexdigest()[:16]
        visual_signature = f"vis_{sig_hash}"

        text_and_context = "\n".join(
            p for p in (extracted_text.strip(), context_text.strip()) if p
        ).strip()
        non_url_text = re.sub(
            r"https?://\S+|www\.\S+", " ", text_and_context, flags=re.IGNORECASE
        ).strip()
        low_non_url = non_url_text.lower()

        text_urls = extract_embedded_urls(text_and_context) if text_and_context else []
        urls = list(dict.fromkeys(qr_urls + text_urls))
        text_upis = (
            list(dict.fromkeys(UPI_HANDLE_REGEX.findall(combined_payload)))
            if combined_payload
            else []
        )
        upi_ids = list(dict.fromkeys(qr_upis + text_upis))
        if not primary_vpa and upi_ids:
            primary_vpa = upi_ids[0]
        phones = (
            list(dict.fromkeys(PHONE_REGEX.findall(combined_payload)))
            if combined_payload
            else []
        )

        # Deterministic URL inspection across ALL extracted URLs
        url_meta = (
            self.url_engine.analyze(text=" ".join(urls))
            if urls
            else {"urls_analyzed": [], "url_risk_score": 0.0, "lexical_flags": []}
        )
        all_url_analyses: List[Dict[str, Any]] = list(url_meta.get("urls_analyzed", []))
        url_score_norm = float(url_meta.get("url_risk_score", 0.0)) / 100.0
        all_urls_allowlisted = bool(all_url_analyses) and all(
            bool(u.get("is_official") and u.get("scheme") == "https")
            for u in all_url_analyses
        )
        any_unknown_url = any(
            str(u.get("url_classification")) == "UNKNOWN" for u in all_url_analyses
        )
        any_suspicious_or_malicious_url = any(
            str(u.get("url_classification")) in ("SUSPICIOUS", "MALICIOUS")
            for u in all_url_analyses
        )

        # RAG Company & Official Claim Verification
        company_check, rag_risk, rag_official_ok = self._retrieve_company_check(
            non_url_text=non_url_text,
            combined_payload=combined_payload,
            qr_items=qr_items,
            urls=urls,
            upi_ids=upi_ids,
            url_analyses=all_url_analyses,
        )
        url_evidence = self._build_url_evidence(
            all_url_analyses, company_check, third_party_platforms=third_party_platforms
        )

        # Safety-disclaimer-aware OCR text analysis
        ocr_evidence, kw_hits, kw_score, residual_text = self._analyze_ocr_evidence(
            extracted_text=extracted_text,
            context_text=context_text,
            ocr_status=ocr_status,
            ocr_note=ocr_note,
        )
        image_forensics = self._compute_image_forensics(
            image_bytes=image_bytes,
            bgr_img=bgr_img,
            visual_signature=visual_signature,
            qr_visual_status=qr_visual_status,
        )

        qr_reasons = [flag for item in qr_items for flag in item.get("risk_flags", [])]
        has_qr = len(qr_items) > 0
        has_urls = len(urls) > 0
        has_scam_keywords = len(kw_hits) > 0
        has_plain_text_qr_only = (
            has_qr
            and all(q["type"] == "text" for q in qr_items)
            and not has_urls
            and not upi_ids
        )
        word_count = len(re.findall(r"[A-Za-z0-9\u0900-\u0D7F]+", residual_text))
        has_benign_hints = any(h in low_non_url for h in BENIGN_RESOURCE_HINTS)

        ml_input = "\n".join(
            p for p in (" ".join(raw_qrs), residual_text) if p and p.strip()
        ).strip() or combined_payload
        ml_res = (
            predict_url_matter(text=ml_input)
            if ml_input
            else {
                "verdict": "SAFE",
                "scam_probability": 0.0,
                "detected_trap_type": "needs_context_low_signal",
                "top_learned_signals": [],
                "metrics": None,
            }
        )
        ml_prob = float(ml_res.get("scam_probability", 0.0))
        learned_signals = list(ml_res.get("top_learned_signals", []))
        detected_trap = str(
            ml_res.get("detected_trap_type", "needs_context_low_signal")
        )
        user_match = (
            find_user_trained_match(combined_payload) if combined_payload else None
        )
        if not (user_match and user_match.get("matched")) and qr_urls:
            best_qr_match: Optional[Dict[str, Any]] = None
            for qr_u in qr_urls:
                qm = find_user_trained_match(qr_u)
                if qm and qm.get("matched"):
                    if (
                        best_qr_match is None
                        or (int(qm.get("label", 0)) == 1 and int(best_qr_match.get("label", 0)) == 0)
                        or float(qm.get("similarity", 0.0)) > float(best_qr_match.get("similarity", 0.0))
                    ):
                        best_qr_match = qm
            if best_qr_match is not None:
                user_match = best_qr_match

        current_model_version = str(
            ml_res.get("model_version")
            or (ml_res.get("metrics") or {}).get("model_version")
            or "url-matter-ml-v3"
        )

        user_matched = bool(user_match and user_match.get("matched"))
        user_label = int(user_match["label"]) if user_matched else None
        user_sim = float(user_match.get("similarity", 0.0)) if user_matched else 0.0
        user_sim_pct = round(user_sim * 100.0, 1)

        ocr_incomplete = ocr_status != "SUCCESS"
        has_unverified_claim = (
            company_check.get("claim_support_status") == "DOES_NOT_ESTABLISH"
        )
        safety_disclaimers = list(ocr_evidence.get("safety_disclaimers", []))

        has_concrete_risk_signal = (
            upi_bonus >= 0.40
            or rag_risk >= 0.55
            or url_score_norm >= 0.45
            or any_suspicious_or_malicious_url
            or has_scam_keywords
        )

        is_official_verified = bool(
            not has_concrete_risk_signal
            and not ocr_incomplete
            and undecodable_count == 0
            and not any_unknown_url
            and not has_unverified_claim
            and not has_plain_text_qr_only
            and not qr_reasons
            and (all_urls_allowlisted or rag_official_ok)
        )

        raw_ml_verdict = str(ml_res.get("verdict") or "LOW_CONFIDENCE")
        if user_matched and user_label == 0:
            effective_ml_verdict = "SAFE"
        elif user_matched and user_label == 1 and user_sim >= 0.88:
            effective_ml_verdict = "SCAM_TRAP"
        elif user_matched and user_label == 1:
            effective_ml_verdict = "SUSPICIOUS"
        else:
            effective_ml_verdict = raw_ml_verdict

        is_suspicious_ml_on_benign = (
            not has_concrete_risk_signal
            and effective_ml_verdict == "SUSPICIOUS"
        )
        is_strong_scam_feedback = (
            user_matched
            and user_label == 1
            and user_sim >= 0.88
            and not all_urls_allowlisted
        )

        # Standalone non-claim benign content (only when NO unverified company/URL/QR claim exists)
        has_concrete_safe_proof = (
            not has_concrete_risk_signal
            and not is_suspicious_ml_on_benign
            and not ocr_incomplete
            and undecodable_count == 0
            and not any_unknown_url
            and not has_unverified_claim
            and not has_plain_text_qr_only
            and not company_check.get("matched")
            and (
                is_official_verified
                or (
                    not has_qr
                    and not has_urls
                    and (
                        bool(safety_disclaimers)
                        or (
                            word_count >= 10
                            and (has_benign_hints or ml_prob < 0.35)
                        )
                    )
                )
            )
        )

        # Missing information / verification gaps (never pretend UNKNOWN is verified!)
        missing_information: List[str] = []
        if ocr_status == "TIMEOUT":
            missing_information.append(
                f"OCR timed out after {self.ocr_timeout_sec:.0f}s; text-based image analysis is incomplete."
            )
        elif ocr_status != "SUCCESS":
            missing_information.append(
                "OCR text extraction could not run/complete; text-based cues were not verified."
            )
        if undecodable_count > 0:
            missing_information.append(
                f"{undecodable_count} visually detected QR pattern(s) could not be decoded — destination remains unverified."
            )
        if any_unknown_url:
            missing_information.append(
                "One or more extracted URLs belong to unverified domains (INSUFFICIENT_REPUTATION_DATA); ownership and external threat reputation are unknown."
            )
        if any(ue.get("shortener_or_redirect_indicators") for ue in url_evidence):
            missing_information.append(
                "Shortened/redirect URL target was NOT followed or fetched over HTTP."
            )
        if has_plain_text_qr_only:
            missing_information.append(
                "Plain-text QR contains no verifiable URL or cryptographic signature; sender intent is unknown."
            )
        if has_unverified_claim:
            missing_information.append(
                f"Official authenticity is unverified ({company_check.get('claim_support_status')} / {company_check.get('link_alignment')}): '{company_check.get('claim_checked')}' could not be established in KavachNet Verified Registry KB."
            )
        if user_matched and user_label == 0 and not is_official_verified:
            missing_information.append(
                f"User-trained SAFE signature matched ({user_sim_pct}% similarity), but training-sample similarity is NOT independent proof of official authenticity."
            )

        # Priority 1: Concrete risk signals OR strong user-trained scam feedback on unverified content
        if has_concrete_risk_signal or is_strong_scam_feedback:
            lexical_flags = [
                str(f)
                for f in url_meta.get("lexical_flags", [])
                if str(f) not in INFORMATIONAL_URL_FLAGS
            ]
            if is_strong_scam_feedback and not has_concrete_risk_signal:
                scam_prob = round(max(0.85, ml_prob), 4)
                confidence = round(0.88 if not ocr_incomplete else 0.76, 4)
                risk_score = round(scam_prob * 100.0, 1)
                verdict = "CRITICAL SCAM"
                ml_verdict = "SCAM_TRAP"
                detected_trap = str(user_match.get("trap_type") or detected_trap)
                reasons = [
                    f"Matched user-trained SCAM signature in reloaded ML classifier ({user_sim_pct}% similarity)."
                ]
                reasons.extend(qr_reasons[:2])
                reasons.extend(company_check.get("retrieved_notes", [])[:1])
                why_selected = (
                    f"Verdict is CRITICAL SCAM because decoded content matched a user-trained scam signature ({user_sim_pct}% similarity)."
                )
            else:
                combined_risk = max(
                    upi_bonus,
                    rag_risk,
                    url_score_norm,
                    kw_score,
                    0.55 * ml_prob + 0.45 * max(upi_bonus, rag_risk, url_score_norm, kw_score),
                )
                if has_scam_keywords and ml_prob >= 0.65:
                    combined_risk = max(combined_risk, ml_prob)

                scam_prob = round(min(0.9999, max(0.0, combined_risk)), 4)
                risk_score = round(scam_prob * 100.0, 1)
                base_conf = 0.88 if scam_prob >= 0.65 else 0.72
                confidence = round(
                    max(0.55, base_conf - (0.12 if ocr_incomplete else 0.0)), 4
                )

                if scam_prob >= 0.65:
                    verdict = "CRITICAL SCAM"
                    ml_verdict = "SCAM_TRAP"
                else:
                    verdict = "SUSPICIOUS"
                    ml_verdict = "SUSPICIOUS"

                reasons = []
                if user_matched and user_label == 1 and user_sim >= 0.88:
                    reasons.append(
                        f"Matched user-trained SCAM signature ({user_sim_pct}% similarity) corroborated by concrete risk indicators."
                    )
                reasons.extend(qr_reasons)
                reasons.extend(company_check.get("retrieved_notes", [])[:2])
                if (
                    has_urls
                    and (url_score_norm >= 0.35 or any_suspicious_or_malicious_url)
                    and lexical_flags
                ):
                    reasons.append(
                        f"URL lexical checks flagged: {', '.join(lexical_flags[:3])}."
                    )
                if kw_hits:
                    reasons.append(
                        f"Detected concrete risk indicator(s) in image text: {', '.join(list(dict.fromkeys(kw_hits))[:3])}."
                    )
                if ocr_status == "TIMEOUT":
                    reasons.append(
                        "Note: OCR timed out, so text-based image analysis is incomplete; verdict is driven by verified QR/URL risk indicators."
                    )
                if ml_res.get("reality_check") and ml_prob >= 0.45 and not reasons:
                    reasons.append(str(ml_res["reality_check"]))
                reasons = list(dict.fromkeys(r for r in reasons if r.strip()))[:5]

                why_selected = (
                    f"Verdict is {verdict} ({risk_score}/100) because concrete phishing/payment/impersonation indicators were detected"
                    + (
                        " in decoded QR/URL artifacts despite OCR timeout."
                        if ocr_status == "TIMEOUT"
                        else "."
                    )
                )
            dos = [
                "Do not scan the QR or click unverified links — confirm through the official app or website.",
                "Save suspicious screenshots/QRs in the Evidence Vault and report scams at cybercrime.gov.in or 1930.",
            ]
            donts = [
                "NEVER scan a QR code or enter your UPI PIN to receive money, refunds, or cashback.",
                "Do NOT pay registration, course, or security fees to links extracted from social media posts.",
            ]

        # Priority 2: Verified official source OR purely non-claim benign content (NEVER overrides unverified claims!)
        elif is_official_verified or has_concrete_safe_proof:
            verdict = "SAFE"
            ml_verdict = effective_ml_verdict if effective_ml_verdict != "LOW_CONFIDENCE" else "SAFE"
            scam_prob = round(min(0.18, max(0.0, ml_prob * 0.25)), 4)
            risk_score = round(scam_prob * 100.0, 1)
            # Calibrated confidence is high ONLY when official verification or complete benign inspection confirms it
            confidence = 0.94 if all_urls_allowlisted else (0.90 if is_official_verified else 0.86)
            detected_trap = "safe_official_resource"
            reasons = []
            if all_urls_allowlisted or rag_official_ok:
                verified_hosts = ", ".join(
                    dict.fromkeys(
                        str(u.get("hostname") or u.get("registered_domain"))
                        for u in all_url_analyses
                        if u.get("hostname") or u.get("registered_domain")
                    )
                )
                if verified_hosts:
                    reasons.append(
                        f"Official verification SUPPORTS authenticity: decoded URL(s) ({verified_hosts}) match KavachNet verified official HTTPS allowlist."
                    )
                else:
                    reasons.append(
                        "Official registry/domain verification SUPPORTS authenticity with zero brand mismatch or scam triggers."
                    )
            if user_matched and user_label == 0:
                reasons.append(
                    f"ML classification also matched user-trained SAFE signature ({user_sim_pct}% training similarity), consistent with verified source evidence."
                )
            if is_suspicious_ml_on_benign and is_official_verified:
                reasons.append(
                    "Note: ML text model showed mild lexical overlap (SUSPICIOUS), but verified official HTTPS domain and zero scam indicators confirm SAFE."
                )
            if safety_disclaimers:
                reasons.append(
                    f"Detected genuine anti-sharing safety disclaimer ({safety_disclaimers[0]}); treated as protective user education, not a threat."
                )
            if not reasons:
                reasons.append(
                    "No QR payment trap, suspicious URL, or scam-urgency indicators detected in the extracted text."
                )
            why_selected = (
                "Verdict is SAFE because independent official domain/registry verification and complete OCR found zero scam indicators."
                if is_official_verified
                else "Verdict is SAFE because OCR completed cleanly with substantive non-claim benign context and no risk indicators."
            )
            dos = [
                "Verify payee name and HTTPS domain carefully inside your official app before proceeding.",
            ]
            donts = [
                "Never approve unexpected UPI collect requests or share OTPs.",
            ]

        # Priority 3: NEEDS_CONTEXT (conflicts between SAFE similarity and unverified sources, unknown companies, SUSPICIOUS on benign content, timeouts, etc.)
        else:
            verdict = "NEEDS_CONTEXT"
            ml_verdict = effective_ml_verdict if effective_ml_verdict != "LOW_CONFIDENCE" else "LOW_CONFIDENCE"
            scam_prob = round(min(0.32, ml_prob * 0.45), 4)
            detected_trap = "needs_context_low_signal"

            if undecodable_count > 0 and not has_qr:
                risk_score = 30.0
                confidence = 0.30
                reasons = [
                    f"Detected {undecodable_count} QR finder pattern(s) visually, but payload could not be decoded — do not assume this QR is safe."
                ]
                why_selected = "Verdict is NEEDS_CONTEXT because an unreadable QR pattern could not be decoded or verified."
            elif ocr_status == "TIMEOUT":
                risk_score = 10.0 if all_urls_allowlisted else 18.0
                confidence = 0.52 if has_qr else 0.22
                reasons = [
                    f"OCR timed out after {self.ocr_timeout_sec:.0f}s; text-based image analysis is incomplete and surrounding text could not be inspected."
                ]
                if all_urls_allowlisted:
                    verified_hosts = ", ".join(
                        dict.fromkeys(
                            str(u.get("hostname") or u.get("registered_domain"))
                            for u in all_url_analyses
                        )
                    )
                    reasons.append(
                        f"Decoded QR payload ({verified_hosts}) matches official HTTPS allowlist, though incomplete OCR keeps full-image verdict at NEEDS_CONTEXT."
                    )
                elif has_qr:
                    reasons.append(
                        f"Decoded {len(qr_items)} QR payload(s) deterministically; review QR details carefully before trusting."
                    )
                if user_matched and user_label == 0:
                    ml_verdict = "SAFE"
                    reasons.append(
                        f"Updated ML model ({current_model_version}) matched user-trained SAFE sample ({user_sim_pct}% similarity), though OCR timeout / unverified domain keeps verdict at NEEDS_CONTEXT."
                    )
                why_selected = "Verdict is NEEDS_CONTEXT because OCR timed out and text-based image context could not be verified."
            elif company_check.get("link_alignment") == "THIRD_PARTY_REGISTRATION_PLATFORM":
                risk_score = 18.0
                confidence = 0.48
                tp_hosts = ", ".join(
                    dict.fromkeys(
                        str(ue.get("registered_domain") or ue.get("hostname") or "")
                        for ue in url_evidence
                        if ue.get("domain_category") == "THIRD_PARTY_REGISTRATION_PLATFORM"
                    )
                )
                inst_ctx = company_check.get("institutional_context_types") or []
                ctx_label = ", ".join(inst_ctx) if inst_ctx else "event/registration"
                reasons = [
                    f"Recognized third-party registration platform detected ({tp_hosts}) for {ctx_label} context — NOT classified as fraudulent simply because it is not a college-owned domain.",
                    "Official institutional sponsorship or college authorization cannot be verified from a third-party URL alone; confirm via the institution's official portal or faculty circular.",
                ]
                why_selected = (
                    "Verdict is NEEDS_CONTEXT because QR uses a legitimate third-party registration platform rather than a verified college-owned domain, so institutional association requires manual confirmation."
                )
            elif is_suspicious_ml_on_benign:
                risk_score = 24.0
                confidence = 0.44
                ml_verdict = "SUSPICIOUS"
                reasons = [
                    "ML classification flagged mild/suspicious text overlap, but concrete phishing, payment, OTP, or brand-impersonation indicators were NOT detected.",
                    "Official authenticity is unverified — treated conservatively as NEEDS_CONTEXT rather than classifying benign/unverified content as malicious.",
                ]
                why_selected = "Verdict is NEEDS_CONTEXT because ML similarity flagged suspicious overlap while content lacked concrete malicious indicators or official verification."
            elif user_matched and user_label == 0:
                # Explicit resolution of user-trained SAFE similarity vs DOES_NOT_ESTABLISH / unverified source!
                risk_score = 16.0
                confidence = 0.45
                ml_verdict = "SAFE"
                reasons = [
                    f"ML classifier matched a user-trained SAFE signature ({user_sim_pct}% training similarity), which reflects prior training feedback — NOT independent proof of official authenticity.",
                ]
                if has_unverified_claim:
                    reasons.append(
                        f"Company/source verification returned {company_check.get('claim_support_status')} / {company_check.get('link_alignment')} — official authenticity is unverified."
                    )
                elif any_unknown_url:
                    unknown_hosts = ", ".join(
                        dict.fromkeys(
                            str(u.get("hostname") or u.get("url"))
                            for u in all_url_analyses
                            if u.get("url_classification") == "UNKNOWN"
                        )
                    )
                    reasons.append(
                        f"Extracted domain(s) ({unknown_hosts}) remain unverified offline (INSUFFICIENT_REPUTATION_DATA); calibrated prediction confidence is capped until officially confirmed."
                    )
                else:
                    reasons.append(
                        "No verified official HTTPS domain or KB source establishes authenticity; SAFE training similarity alone is insufficient."
                    )
                why_selected = "Verdict is NEEDS_CONTEXT because SAFE training-sample similarity does not replace missing official verification (DOES_NOT_ESTABLISH / UNVERIFIED_NO_OFFICIAL_LINK)."
            elif any_unknown_url:
                risk_score = round(
                    max(18.0, float(url_meta.get("url_risk_score", 18.0))), 1
                )
                confidence = 0.48
                unknown_hosts = ", ".join(
                    dict.fromkeys(
                        str(u.get("hostname") or u.get("url"))
                        for u in all_url_analyses
                        if u.get("url_classification") == "UNKNOWN"
                    )
                )
                reasons = [
                    f"Unverified domain(s) detected ({unknown_hosts}): domain ownership and live reputation could not be verified offline (UNKNOWN is never treated as SAFE)."
                ]
                if safety_disclaimers:
                    reasons.append(
                        f"Detected anti-sharing safety disclaimer ({safety_disclaimers[0]}) in image text without active credential solicitation."
                    )
                why_selected = "Verdict is NEEDS_CONTEXT because extracted URL ownership/reputation is UNKNOWN and lacks verified official confirmation."
            elif has_unverified_claim:
                risk_score = 20.0
                confidence = 0.42
                reasons = list(company_check.get("retrieved_notes", [])[:2]) or [
                    "Official, college, or recruitment claim detected without a matching verified source or official HTTPS domain."
                ]
                if "unverified" not in " ".join(reasons).lower():
                    reasons.append(
                        "No concrete scam triggers were detected, but official authenticity remains unverified."
                    )
                why_selected = "Verdict is NEEDS_CONTEXT because KavachNet KB does not establish this organization/claim while no malicious indicators were detected."
            elif has_plain_text_qr_only:
                risk_score = 12.0
                confidence = 0.40
                reasons = [
                    "Decoded plain-text QR contains no URL, UPI payment URI, or scam trigger; sender authenticity cannot be verified from QR text alone."
                ]
                why_selected = "Verdict is NEEDS_CONTEXT because plain-text QR payloads lack verifiable domain or merchant identity."
            else:
                risk_score = 15.0 if combined_payload else 0.0
                confidence = 0.25 if combined_payload else 0.12
                reasons = [
                    "Low signal: no QR code, URL, or explicit scam/safe proof detected in this graphic — verify the sender profile and message context."
                ]
                why_selected = "Verdict is NEEDS_CONTEXT because insufficient threat or verification evidence was present."

            if company_check.get("retrieved_notes") and not has_unverified_claim:
                reasons.extend(company_check["retrieved_notes"][:1])
            reasons = list(dict.fromkeys(r for r in reasons if r.strip()))[:4]

            dos = [
                "Verify the sender's official profile, domain ownership, and surrounding message context independently.",
                "If a clearer screenshot or follow-up message with a link/UPI request is shared, scan it in KavachNet.",
            ]
            donts = [
                "Do not assume an unverified or UNKNOWN QR/domain (or a prior SAFE training similarity match) is authentic without official confirmation.",
                "Never pay fees, share OTPs, or enter your UPI PIN via an unverified QR.",
            ]

        ml_classification = {
            "ml_verdict": ml_verdict,
            "scam_probability": round(ml_prob, 4),
            "training_sample_similarity": round(user_sim, 4) if user_matched else None,
            "training_sample_label": (
                ("SAFE" if user_label == 0 else "SCAM") if user_matched else None
            ),
            "similarity_is_proof": False,
            "detected_trap_type": detected_trap,
            "model_version": current_model_version,
            "updated_model_used": True,
        }
        verification_limitation = (
            "Official authenticity could not be verified ("
            + f"{company_check.get('claim_support_status')} / {company_check.get('link_alignment')}"
            + ")."
            if not is_official_verified and (has_unverified_claim or any_unknown_url or user_matched or has_qr or has_urls)
            else None
        )
        verification_result = {
            "official_source_verified": is_official_verified,
            "claim_support_status": company_check.get("claim_support_status", "NOT_APPLICABLE"),
            "link_alignment": company_check.get("link_alignment", "NOT_APPLICABLE"),
            "url_verification_status": (
                "VERIFIED_OFFICIAL"
                if all_urls_allowlisted
                else "RISK_DETECTED"
                if any_suspicious_or_malicious_url
                else "UNKNOWN_UNVERIFIED"
                if any_unknown_url
                else "NO_URL_PRESENT"
            ),
            "ocr_status": ocr_status,
            "limitation": verification_limitation,
        }

        # Build explicit structured evidence_items (DETECTED / NOT_DETECTED / UNKNOWN)
        evidence_items: List[Dict[str, str]] = [
            {
                "indicator": "QR Code Detection",
                "status": qr_evidence["qr_detection_status"],
                "evidence": (
                    f"{len(qr_items)} decoded: " + "; ".join(q["payload"] for q in qr_items[:3])
                    if qr_items
                    else qr_evidence["verification_note"]
                ),
                "explanation": qr_evidence["verification_note"],
            },
            {
                "indicator": "URL / Domain Verification",
                "status": (
                    "DETECTED"
                    if any_suspicious_or_malicious_url or all_urls_allowlisted
                    else "UNKNOWN"
                    if any_unknown_url
                    else "NOT_DETECTED"
                ),
                "evidence": (
                    "; ".join(
                        f"{ue['exact_url']} -> {ue['url_classification']} ({ue['https_status']}, {ue.get('domain_category', 'UNVERIFIED')})"
                        for ue in url_evidence[:3]
                    )
                    if url_evidence
                    else "No URL detected in QR payloads or image text."
                ),
                "explanation": (
                    url_evidence[0]["verification_note"]
                    if url_evidence
                    else "No HTTP/HTTPS URL extracted."
                ),
            },
            {
                "indicator": "UPI / Payment URI",
                "status": "DETECTED" if upi_ids else "NOT_DETECTED",
                "evidence": ", ".join(upi_ids) if upi_ids else "No UPI URI or VPA handle detected.",
                "explanation": (
                    "UPI payment QR/handle found — verify payee and never scan to receive money."
                    if upi_ids
                    else "No UPI payment request found."
                ),
            },
            {
                "indicator": "OCR Text Extraction",
                "status": (
                    "DETECTED"
                    if ocr_status == "SUCCESS" and bool(extracted_text)
                    else "NOT_DETECTED"
                    if ocr_status == "SUCCESS"
                    else "UNKNOWN"
                ),
                "evidence": (
                    extracted_text[:200]
                    if ocr_status == "SUCCESS" and extracted_text
                    else ocr_note
                ),
                "explanation": ocr_note,
            },
            {
                "indicator": "Safety Warning Disclaimer",
                "status": (
                    "DETECTED"
                    if safety_disclaimers
                    else "UNKNOWN"
                    if ocr_incomplete
                    else "NOT_DETECTED"
                ),
                "evidence": (
                    "; ".join(safety_disclaimers)
                    if safety_disclaimers
                    else ocr_note
                    if ocr_incomplete
                    else "No anti-sharing safety disclaimer found."
                ),
                "explanation": (
                    "Anti-sharing warning detected and excluded from scam risk triggers."
                    if safety_disclaimers
                    else "Text could not be inspected because OCR did not complete."
                    if ocr_incomplete
                    else "No safety disclaimer present."
                ),
            },
            {
                "indicator": "RAG / Official Claim Verification",
                "status": (
                    "DETECTED"
                    if company_check.get("claim_support_status") in ("SUPPORTS", "CONTRADICTS")
                    else "UNKNOWN"
                    if has_unverified_claim
                    else "NOT_DETECTED"
                ),
                "evidence": company_check.get("claim_checked", "No official claim checked."),
                "explanation": (
                    f"{company_check.get('claim_support_status')} via {company_check.get('source_document')}"
                    if company_check.get("matched")
                    else "No company, college, or recruitment claim detected."
                ),
            },
            {
                "indicator": "Image Forensics (SHA-256 / ELA)",
                "status": (
                    "DETECTED"
                    if image_forensics.get("manipulation_indicators")
                    else "NOT_DETECTED"
                ),
                "evidence": (
                    f"SHA-256 {image_forensics['sha256_hash'][:16]}... • ELA {image_forensics['ela_anomaly_score']}/100"
                    if image_forensics.get("ela_anomaly_score") is not None
                    else f"SHA-256 {image_forensics['sha256_hash'][:16]}... • ELA unavailable"
                ),
                "explanation": image_forensics["forensic_note"],
            },
        ]

        # Top evidence: ONLY DETECTED items or explicit verdict-supporting reasons
        top_evidence = [
            r for r in reasons if r.strip()
        ][:4]

        verdict_explanation = {
            "final_verdict": verdict,
            "risk_score": risk_score,
            "confidence": confidence,
            "top_evidence": top_evidence,
            "missing_information": missing_information,
            "why_selected": why_selected,
            "recommended_actions": {
                "dos": dos,
                "donts": donts,
            },
        }

        return {
            "file_name": file_name,
            "verdict": verdict,
            "ml_verdict": ml_verdict,
            "confidence": confidence,
            "risk_score": risk_score,
            "scam_probability": scam_prob,
            "detected_trap_type": detected_trap,
            "qr_codes": qr_items,
            "qr_evidence": qr_evidence,
            "url_evidence": url_evidence,
            "extracted_text": extracted_text,
            "ocr_status": ocr_status,
            "ocr_note": ocr_note,
            "ocr_evidence": ocr_evidence,
            "image_forensics": image_forensics,
            "evidence_items": evidence_items,
            "verdict_explanation": verdict_explanation,
            "ml_classification": ml_classification,
            "verification_result": verification_result,
            "reasons": reasons,
            "company_check": company_check,
            "institutional_verification": company_check.get(
                "institutional_verification", empty_company_check["institutional_verification"]
            ),
            "upi_vpa": primary_vpa,
            "urls": urls,
            "upi_ids": upi_ids,
            "phones": phones,
            "top_learned_signals": learned_signals,
            "visual_signature": visual_signature,
            "trainable_payload": combined_payload,
            "metrics": ml_res.get("metrics"),
            "dos": dos,
            "donts": donts,
        }
