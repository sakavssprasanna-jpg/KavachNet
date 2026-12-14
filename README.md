# KavachNet — AI-Powered Multi-Modal Digital Protection & 1930 Cybercrime Recovery Platform

**KavachNet** is a full-stack cybersecurity command center built specifically for Indian digital threat vectors—combining **Feature #1: NLP & URL Matter ML Shield**, **Feature #2: Voice Call & Digital Arrest Guard**, **Feature #3: Visual & QR Shield with Company/College RAG Verification**, **Feature #4: Post-Scam Incident & Recovery Assistant + RAG AI Recovery Companion**, and **Family Guardian SOS & Official Indian Cybercrime Helpline Access (`1930` / `cybercrime.gov.in` / `sancharsaathi.gov.in`)**.

---

## Table of Contents

1. [Platform Philosophy & 3-Stage Scam Defense Lifecycle](#1-platform-philosophy--3-stage-scam-defense-lifecycle)
2. [End-to-End Architecture & Complete Repository Inventory](#2-end-to-end-architecture--complete-repository-inventory)
3. [Detailed Workflows (End-to-End User & Data Flows)](#3-detailed-workflows-end-to-end-user--data-flows)
4. [Setup, Environment Configuration & Exact Commands to Run](#4-setup-environment-configuration--exact-commands-to-run)
5. [FastAPI Backend API Reference (All 20 Endpoints)](#5-fastapi-backend-api-reference-all-20-endpoints)
6. [ML Pipelines, Calibration, Datasets & Verified Benchmark Metrics](#6-ml-pipelines-calibration-datasets--verified-benchmark-metrics)
7. [Complete Line-by-Line Code Walkthrough — Backend](#7-complete-line-by-line-code-walkthrough--backend)
8. [Complete Line-by-Line Code Walkthrough — Frontend](#8-complete-line-by-line-code-walkthrough--frontend)

---

## 1. Platform Philosophy & 3-Stage Scam Defense Lifecycle

KavachNet defends citizens across all three temporal phases of an Indian cyber scam while maintaining strict **evidence grounding** (never fabricating unseen threat indicators, never treating unknown domains as `SAFE`, never promising automatic bank freezes or guaranteed refunds, and never claiming SHA-256 evidence files are attached when zero hashes exist):

1. **BEFORE (Prevent — Feature #1 & Feature #3):**
   - Inspects pasted SMS, WhatsApp/Telegram messages, internship/course forwards, `.txt`/`.eml`/`.html` files, URLs, and uploaded screenshot/QR posters before money or credentials leave the user.
   - Separates explicit credential theft requests (`DETECTED`) from bank anti-sharing safety warnings (`NOT_DETECTED` for theft, `DETECTED` for safety warning) and isolated mentions (`UNKNOWN`).
2. **DURING (Detect & Intervene — Feature #2):**
   - Accepts `.mp4`, `.mp3`, `.wav`, `.m4a`, `.ogg`, `.webm` recordings (or pasted transcripts), extracts 16 kHz audio via FFmpeg, transcribes English, Telugu, Hindi, and mixed **Teluglish** calls via Gemini Multimodal API (with optional local Faster-Whisper / `SpeechRecognition` fallback), scores `FAKE_CALL` vs. `REAL_CALL` vs. `NEEDS_CONTEXT` using calibrated ML + 8 negation-aware escalation triggers, explains **Why Fake**, builds an independent **3-Stage Call Progression Timeline**, and unlocks on-demand **Trap-Check Verification Questions**.
3. **AFTER (Recover & Seal Proof — Feature #4 & Contacts):**
   - Extracts Indicators of Compromise (UPI IDs, 12-digit UTRs, phone numbers, URLs, emails, `@handles`), computes deterministic in-memory **SHA-256** file/text digests, guides **1930 Golden-Hour** and **cybercrime.gov.in / Chakshu** checklists using accurate non-guaranteed lien wording, runs an interactive **RAG-backed AI Recovery Companion** (with confirmation-gated follow-up scammer demand appending that preserves original timeline steps), and exports editable **`.txt`** / **`.json`** NCRP complaint bundles.

### Visual & Semantic Color System (`#060B19` / `#0F172A`)
- **Safe / Protected:** Emerald Teal (`#10B981`)
- **AI Analysis / Active Shield:** Cyan Blue (`#06B6D4`)
- **Elevated Warning / Suspicious:** Amber (`#F59E0B`)
- **Critical Scam / Digital Arrest:** Crimson Red (`#EF4444`)

---

## 2. End-to-End Architecture & Complete Repository Inventory

```mermaid
flowchart TD
    UI["React 19 + TypeScript + Tailwind CSS v4 UI (Vite :5173)"] --> API["frontend/src/services/api.ts (API_BASE :8001/api)"]
    API -->|HTTP JSON & Multipart FormData| FastAPI["FastAPI Server (backend/main.py :8001)"]
    API -.->|Offline/Fallback Mode for Non-Blocked Flows| Local["Web Crypto SHA-256 + Deterministic Offline Heuristics"]

    FastAPI --> F1["Feature #1: url_matter_classifier.py + url_engine.py + nlp_engine.py"]
    FastAPI --> F2["Feature #2: voice_engine.py (FFmpeg + Gemini API) + call_classifier.py"]
    FastAPI --> F3["Feature #3: vision_qr_engine.py (OpenCV Multi-QR + RapidOCR + ELA + RAG + ML)"]
    FastAPI --> F4["Feature #4: incident_recovery_engine.py + recovery_companion_engine.py"]
    FastAPI --> Vault["evidence_vault.py (Canonical Sorted-JSON SHA-256)"]

    F1 <-->|Active Learning POST /api/ml/train-url-matter| M1["url_matter_model.joblib + url_matter_dataset.json"]
    F2 <-->|Active Learning POST /api/ml/train-call| M2["call_verdict_model.joblib + call_training_dataset.json"]
    F3 -->|ML Scoring & User Feedback Reuse| F1
    F3 -->|Corporate & College Verification| KB1["company_verification_kb.json"]
    F4 -->|Verified Indian Cyber Guidance| KB2["recovery_companion_kb.json"]
```

### Complete File Inventory

| File Path | Lines | Responsibility |
| --- | ---: | --- |
| `backend/.env.example` | 8 | Template for `GEMINI_API_KEY`, optional Gemini model override, and local ASR toggle |
| `backend/requirements.txt` | 28 | FastAPI, Pydantic, scikit-learn, sentence-transformers, OpenCV, Pillow, `google-genai`, `faster-whisper`, `imageio-ffmpeg` |
| `backend/main.py` | 727 | FastAPI app initialization, CORS, startup `.env` & Gemini/Whisper warmup, Pydantic DTOs, 20 REST endpoints |
| `backend/engines/__init__.py` | 1 | Package docstring for KavachNet forensic engines |
| `backend/engines/url_matter_classifier.py` | 1,608 | Pure data-driven Word+Char TF-IDF + Calibrated LogReg + context-aware credential/OTP/PIN NLP + active learning |
| `backend/engines/url_engine.py` | 457 | URL extractor, `tldextract` split, 44 official allowlisted domains, Shannon entropy, lexical checks, WHOIS age |
| `backend/engines/nlp_engine.py` | 588 | 3-tier semantic Indian scam matcher (`all-MiniLM-L6-v2` -> TF-IDF -> Python n-grams) + `build_call_guidance` |
| `backend/engines/voice_engine.py` | 1,818 | `.mp4`/audio prosody inspection, FFmpeg 16 kHz WAV/32 kbps MP3 extraction, Gemini Multimodal STT, Whisper/SR fallback |
| `backend/engines/call_classifier.py` | 2,039 | `call-ml-v3` classifier, negation sanitizer, 8 escalation triggers, 3-stage progression timeline, trap-check questions |
| `backend/engines/vision_qr_engine.py` | 2,655 | Multi-pass OpenCV multi-QR detector, bounded RapidOCR, image ELA forensics, Company & College RAG, ML fusion |
| `backend/engines/vision_ela_engine.py` | 432 | JPEG Error Level Analysis (Q90 residual heatmap) + synthetic receipt test generator |
| `backend/engines/incident_recovery_engine.py` | 587 | IOC regex extraction, urgency triage, Golden-Hour 1930 checklist, conditional SHA-256 draft, `append_demand`, memory hasher |
| `backend/engines/recovery_companion_engine.py` | 700 | TF-IDF RAG companion over official Indian cyber KB, progress inference, capability bounds, demand continuation gating |
| `backend/engines/evidence_vault.py` | 24 | Canonical sorted-JSON SHA-256 sealer for forensic incident bundles |
| `backend/scripts/train_url_matter_model.py` | 48 | CLI script to train/evaluate/save `url_matter_model.joblib` & `url_matter_metrics.json` |
| `backend/scripts/train_call_model.py` | 55 | CLI script to train/evaluate/smoke-test/save `call_verdict_model.joblib` & `call_model_metrics.json` |
| `backend/data/url_matter_dataset.json` | 1,622 | 270 labeled URL/matter training records (246 seed + 24 user feedback) |
| `backend/data/url_matter_heldout_eval.json` | 242 | 40 zero-overlap held-out benchmark samples (20 safe + 20 scam across 18 categories) |
| `backend/data/call_training_dataset.json` | 1,616 | 269 labeled call records (263 seed + 6 user feedback across 7 trap/real types) |
| `backend/data/call_samples.json` | 212 | Legacy 42-sample call training seed (`LEGACY_DATA_PATH` fallback) |
| `backend/data/company_verification_kb.json` | 231 | 10 companies, 9 institutions, 10 trusted 3rd-party platforms, 5 LinkedIn scam patterns |
| `backend/data/recovery_companion_kb.json` | 125 | 8 verified official I4C/NPCI/DoT/CERT-In cybercrime recovery KB documents |
| `backend/models/url_matter_metrics.json` | 191 | Saved CV + held-out evaluation metrics, calibration bins, top tokens & recent feedback |
| `backend/models/call_model_metrics.json` | 127 | Saved CV metrics, sample counts, top tokens & recent user feedback |
| `backend/tests/test_nlp_url_shield_regression.py` | 361 | 22 unittest regression tests for Feature #1 + FastAPI endpoints + active learning |
| `backend/tests/test_voice_guard_regression.py` | 280 | 14 unittest regression tests for Feature #2 + negation handling + call training |
| `backend/tests/test_visual_qr_shield_regression.py` | 675 | 20 unittest regression tests for Feature #3 multi-QR, college RAG, OCR timeout & active learning |
| `backend/tests/test_recovery_companion_regression.py` | 301 | 14 unittest regression tests for Feature #4 draft integrity, 1930 wording, demand append & RAG boundaries |
| `frontend/package.json` | 25 | React 19, Lucide Icons, TypeScript ~5.7.2, Vite 6, Tailwind CSS v4 |
| `frontend/vite.config.ts` | 16 | Vite dev server (`:5173`) proxying `/api` -> `http://127.0.0.1:8001` |
| `frontend/index.html` | 18 | Dark HTML shell loading Inter, JetBrains Mono & Plus Jakarta Sans |
| `frontend/tsconfig.json` & `.app.json` & `.node.json` | 7 / 22 / 20 | Strict TS project references & compiler options |
| `frontend/src/main.tsx` | 10 | React `StrictMode` mount onto `#root` |
| `frontend/src/vite-env.d.ts` | 1 | Vite client type reference |
| `frontend/src/index.css` | 102 | Cyber-dark theme CSS variables, glassmorphic cards, scrollbars, pulse/scan keyframes, print styles |
| `frontend/src/utils/crypto.ts` | 78 | Web Crypto SHA-256 (with 64-hex fallback), Shannon entropy, IOC extractor, UTC formatter |
| `frontend/src/types/kavach.ts` | 697 | Complete TypeScript contracts across all 4 features, audits, models & recovery companion |
| `frontend/src/data/presets.ts` | 552 | 4 shield engine cards, 5 NLP presets, Voice/Vision presets, 4 Vault seeds, 3 Contacts, 4 Co-Pilot scenarios |
| `frontend/src/services/api.ts` | 2,384 | HTTP client (`:8001/api`), FormData uploaders, deterministic fallbacks & Co-Pilot rule matcher |
| `frontend/src/App.tsx` | 178 | Top-level view state (`dashboard`, `scanner`, `assistant`, `contacts`), SOS & 1930 modal orchestration |
| `frontend/src/components/LayoutShell.tsx` | 238 | Left sidebar navigation (4 routes), sticky status bar, Emergency 1930 SOS trigger |
| `frontend/src/components/RadialGauge.tsx` | 98 | Animated `requestAnimationFrame` SVG radial gauge (`safety` & `risk` modes) |
| `frontend/src/components/SeverityBadge.tsx` | 72 | Color-coded badge (`SAFE`, `SUSPICIOUS`, `CRITICAL SCAM`, `UNVERIFIED`, `NEEDS_CONTEXT`, `UNKNOWN`) |
| `frontend/src/components/EmergencySosModal.tsx` | 187 | Instant `tel:1930`, `cybercrime.gov.in`, and Family SOS alert broadcast modal |
| `frontend/src/components/Report1930Modal.tsx` | 248 | Printable / downloadable 1930 NCRP complaint dossier modal |
| `frontend/src/pages/DashboardView.tsx` | 411 | Protection Dashboard: 4 feature cards, Safety Radial Gauge, 3-stage lifecycle strip, recent telemetry |
| `frontend/src/pages/ScannerView.tsx` | 2,743 | Multi-Modal Threat Scanner workspace (Tabs A, B, C, D + Model Training Proof modals) |
| `frontend/src/pages/IncidentRecoveryView.tsx` | 1,333 | Incident & Recovery Assistant (Intake, Timeline/IOCs, AI Companion chat, Checklist, SHA-256 Log, Draft Export) |
| `frontend/src/pages/ContactsView.tsx` | 363 | Family & Trusted Contacts CRUD + SOS test broadcast + Official Cyber & Helpline Quick Links |
| `frontend/src/pages/CopilotView.tsx` | 1,052 | Standalone bilingual EN/Telugu Co-Pilot view (retained on disk; replaced in main nav by `IncidentRecoveryView`) |
| `frontend/src/pages/EvidenceVaultView.tsx` | 189 | Standalone SHA-256 Evidence Vault view (retained on disk; replaced in main nav by `IncidentRecoveryView`) |

---

## 3. Detailed Workflows (End-to-End User & Data Flows)

### Workflow 0: Application Shell, Navigation & Emergency 1930 SOS
- `frontend/src/App.tsx` manages active view state (`dashboard` -> `DashboardView`, `scanner` -> `ScannerView`, `assistant` -> `IncidentRecoveryView`, `contacts` -> `ContactsView`), contact list (`INITIAL_TRUSTED_CONTACTS`), seeded evidence records (`INITIAL_EVIDENCE_VAULT`), `EmergencySosModal`, and `Report1930Modal`.
- `LayoutShell.tsx` pins the 4-item left sidebar (**Protection Dashboard**, **Multi-Modal Threat Scanner**, **Incident & Recovery Assistant**, **Family & Trusted Contacts**), a sticky top bar (`"KavachNet Shield Active • Multi-Modal AI Engine Ready • I4C 1930"`), and the crimson **"Emergency 1930 SOS"** button.
- Clicking **Emergency 1930 SOS** opens `EmergencySosModal.tsx`, offering one-tap dialing (`tel:1930`), direct external access to `https://cybercrime.gov.in`, quick jump into the Recovery Assistant (`onOpenVault` / `onOpenCopilot`), and one-click guardian notification broadcast via `POST /api/alerts/family-sos`.

---

### Workflow 1: Feature #1 — NLP & URL Matter ML Shield (Tab A)
1. **Input & Live Extraction:** User enters an SMS, WhatsApp/Telegram forward, URL, or uploads a `.txt`/`.eml`/`.html` file in `ScannerView.tsx` (Tab A). Embedded URLs (`http://`, `https://`, `www.`) are immediately extracted locally via `extractUrlsFromText` and displayed as interactive pills.
2. **Backend Request (`POST /api/scan/url-matter`):** `analyzeUrlMatter` posts `{ text, url }` with an 8s timeout to `http://127.0.0.1:8001/api/scan/url-matter`.
3. **ML + Context-Aware URL & Credential Engine (`url_matter_classifier.py` + `url_engine.py`):**
   - `UrlEntropyEngine` extracts and splits each hostname via `tldextract` (with `.in` second-level domain fallback), checks the 44-domain `ALLOWLISTED_DOMAINS` registry, flags `@` redirects, raw IPs, 7 high-risk TLDs, 26 impersonated brand tokens, high Shannon entropy (`>= 4.15` / `>= 3.75`), plain HTTP + auth paths, and optional WHOIS domain age (`< 30` days), classifying each URL as `BENIGN`, `SUSPICIOUS`, `MALICIOUS`, or `UNKNOWN`.
   - `UrlMatterClassifier` runs the `FeatureUnion` (`word` 1–3 n-grams + `char_wb` 3–5 n-grams) + calibrated `LogisticRegression` model (`url-matter-ml-v3.r*`), checks cosine similarity (`>= 0.88`) against persisted user-trained feedback, and isolates clauses with `_analyze_credential_intent` so anti-sharing disclaimers (`"HDFC Bank never asks for OTP"`) mark `safety_warning = DETECTED` and `otp_request = NOT_DETECTED`, explicit theft imperatives mark `DETECTED`, and ambiguous standalone mentions return `UNKNOWN`.
4. **Evidence-Grounded Output & Live Active Learning:**
   - Returns exact `DETECTED` / `NOT_DETECTED` / `UNKNOWN` states across 8 structured indicators, positive-only `detected_evidence`, separate `general_risk_indicators`, per-URL verdicts, calibrated `scam_probability`, and trap archetype (`paid_course_certificate_trap`, `fake_job_internship_trap`, `lookalike_redirect_phishing`, `qr_otp_payment_trap`, `safe_official_resource`, etc.).
   - Clicking **Mark & Train as Scam** or **Mark & Train as Safe** sends `POST /api/ml/train-url-matter`, upserting into `backend/data/url_matter_dataset.json`, recalculating CV + zero-overlap held-out metrics, atomically overwriting `url_matter_model.joblib`, and reloading the in-memory singleton—provable in the **Model Training Proof** drawer (`GET /api/ml/url-matter-stats`).

---

### Workflow 2: Feature #2 — Voice Call & Digital Arrest Guard (Tab B)
1. **Media / Transcript Input:** User drops or selects `.mp4`, `.mp3`, `.wav`, `.m4a`, `.ogg`, `.webm` media in Tab B (with instant `<video controls>` or `<audio controls>` playback preview) or pastes call transcript text.
2. **Backend Request (`POST /api/scan/voice`):** `analyzeVoiceCall` sends `FormData` with a 180s timeout to accommodate multi-minute video/audio transcription. If offline on a real file upload (`!isPreset`), it honestly returns `UNVERIFIED` with exact connection error rather than faking results.
3. **Audio Preprocessing & Multilingual STT (`voice_engine.py`):**
   - `VoiceGuardEngine` extracts normalized 16 kHz mono WAV (`dynaudnorm`) and compact 32 kbps MP3 via `ffmpeg` / `imageio-ffmpeg` (falling back through `wave`, `librosa`, `ffprobe`, and ISO-BMFF `mvhd` atom parsing for duration/energy telemetry).
   - Checks PCM RMS (`>= 0.0012`) to detect silent files cleanly, then calls Gemini Multimodal API (`google-genai` SDK inline/file upload or `httpx` REST fallback) to transcribe English, Telugu, Hindi, and mixed **Teluglish** speech verbatim (with optional local `faster-whisper` + chunked `SpeechRecognition` only if `KAVACHNET_ALLOW_LOCAL_ASR_FALLBACK=1`).
4. **Call Classifier & Progression Forensics (`call_classifier.py`):**
   - `CallAuthenticityClassifier` (`call-ml-v3`) strips negated safety policies via `_strip_negated_safety_phrases` (handling Oxford commas, hypothetical `"if anyone asks..."` warnings, and preserving contrast clauses after `but`/`however`), evaluates 8 escalation triggers (`upfront_fee`, `task_group_referral`, `direct_offer_no_interview`, `otp_credential_request`, `upi_pin_qr_trap`, `remote_access_request`, `authority_impersonation_coercion`, `artificial_urgency`) alongside genuine recruitment/service/casual markers, and fuses calibrated TF-IDF + LogisticRegression probability with rule risk.
   - Outputs `call_matter`, `verdict` (`SAFE`, `SUSPICIOUS`, `CRITICAL SCAM`, `NEEDS_CONTEXT`, `UNVERIFIED`), `why_fake` explanations, an independent **3-Stage Call Progression Timeline** (`Opening Hook` -> `Core Discussion` -> `Final Ask / Escalation`), **End-of-Call Actions**, and on-demand **Trap-Check Questions** (each showing expected *Safe Reply* vs. *Scammer Reply*).
5. **Re-Analysis & Active Learning:** Users can edit `call_matter` directly in the UI and click **Re-Analyze Matter**, inspect the **Call Model Training Proof** modal (`GET /api/ml/call-stats`), or click **Mark & Train as Fake Call / Real Call** (`POST /api/ml/train-call`) weighted `4.0x` on retraining.

---

### Workflow 3: Feature #3 — Visual & QR Shield + Company/College RAG (Tab C)
1. **Upload & Scan (`POST /api/scan/visual-qr`):** User uploads a screenshot, WhatsApp flyer, payment poster, or campus notice (`.png`, `.jpg`, `.jpeg`, `.webp`).
2. **Deterministic Multi-QR + Bounded OCR + ELA Pipeline (`vision_qr_engine.py`):**
   - **Multi-Pass Multi-QR Detection:** Runs up to 5 progressive passes (`detectAndDecodeMulti` on BGR/Gray/2x Upscaled, iterative bounding-box whiteout masking, binary threshold morphological contour ROI crops, 2x2 quadrants) so multi-QR posters decode all codes independently without overwriting one another, reporting `total_detected_count`, `decoded_count`, and `undecodable_count`.
   - **Bounded RapidOCR:** Executes `RapidOCR` in a `ThreadPoolExecutor` bounded to 15.0s in `main.py` (`TIMEOUT`/`FAILED` states explicitly reported; OCR timeout downgrades non-malicious QR cases to `NEEDS_CONTEXT`).
   - **Image Forensics:** Computes SHA-256 visual signature and JPEG Q90 ELA anomaly residuals via `VisionElaEngine._compute_ela`.
3. **Company & College Institutional RAG (`company_verification_kb.json`):**
   - Matches official domains for 10 major companies (e.g., Amazon, Google, Microsoft, TCS, SBI), 9 Indian institutions (`IITB`, `IITM`, `NITW`, `JNTUH`, `NPTEL`, etc.), and 10 `trusted_third_party_platforms` (`unstop.com`, `devfolio.co`, `forms.gle`, etc.).
   - Distinguishes platform ownership from institutional authorization: a `forms.gle` QR is labeled `Google Forms (Google LLC)` (`THIRD_PARTY_REGISTRATION_PLATFORM`) and never falsely flagged as a Google hiring brand mismatch, returning `NEEDS_CONTEXT` unless official college ownership or explicit scam proof exists.
4. **Anti-Override Policy & Active Learning:**
   - A 100% similarity match against a user-trained `SAFE` sample is explicitly labeled `similarity_is_proof: false` and cannot override unverified company/college status into `SAFE` (stays `NEEDS_CONTEXT`).
   - Live retraining reuses `POST /api/ml/train-url-matter` and exposes transparent 5-step training status badges (`Feedback Received` -> `Saved` -> `Retrained` -> `Model Version Updated` -> `Active on Next Prediction`).

---

### Workflow 4: Unified Risk Fusion (Tab D)
- Aggregates scores across all executed modalities in Tab D (`NLP & URL`: 35%, `Voice Guard`: 40%, `Visual & QR`: 25% weights), renders the combined risk `<RadialGauge mode="risk">`, consolidated Do's/Don'ts, and allows escalating directly into the Incident & Recovery Assistant (`onEscalateToCopilot`).

---

### Workflow 5: Feature #4 — Incident & Recovery Assistant + AI Recovery Companion
1. **Case Investigation (`POST /api/incident/investigate`):**
   - User fills Section 1 (scam category across 5 types, date/time, INR loss, bank/platform, optional victim name, suspect identifiers, and incident summary—or loads one-click presets for UPI Fraud / Internship Fee Scam).
   - `IncidentRecoveryEngine` deterministically generates `KN-CASE-<sha256[:8]>`, extracts 6 IOC types (UPI IDs, 12-digit/prefixed UTRs, `+91` phones, URLs, emails, social `@handles`), calculates `CRITICAL`/`HIGH`/`ELEVATED` urgency, reconstructs a 4-step timeline, builds a contextual checklist, and compiles a 6-section NCRP/bank complaint draft.
2. **SHA-256 Evidence Log (`POST /api/incident/evidence-hash`):**
   - Hashes uploaded files or pasted chat/SMS logs strictly in memory (zero disk storage) and dynamically syncs digests into Section 4 of the editable complaint draft (`buildSyncedDraft`).
   - **Conditional Evidence Integrity:** When `0` evidence hashes exist, Section 4 and the closing declaration explicitly state *"No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission."*
3. **AI Recovery Companion (`POST /api/incident/companion`):**
   - Context-aware & checklist-progress-aware TF-IDF RAG assistant over 8 official KB documents (`recovery_companion_kb.json`).
   - Recognizes natural-language completion (*"I already contacted 1930"*) to suggest checklist ticks, refuses refund/freeze guarantees (`safety_notice`), flags out-of-KB queries honestly (`information_unavailable: true`), and uses accurate non-guaranteed **1930** lien/hold language.
   - **Confirmation-Gated Follow-Up Demands (`POST /api/incident/append-demand`):** When the user reports an additional scammer demand (e.g., *"The scammer is demanding an additional ₹5,000 kit fee"*), the companion recognizes continuation of `case_id`, tells the user to **stop all further payments**, extracts the new amount/IOCs into `pending_case_update`, and waits for **Confirm & Append to Case** vs. **Decline (Keep Original)**. Confirming preserves every original timeline step verbatim and appends a follow-up timeline step; declining leaves the original case completely unmodified.
4. **One-Click Complaint Export:** Users can sync, edit, copy, or download `{case_id}_Recovery_Report.txt` and `{case_id}_Case_Bundle.json`.

---

### Workflow 6: Family & Trusted Contacts + Official Helplines
- `ContactsView.tsx` manages emergency guardian contacts (name, relationship, phone, optional email, active/paused alert toggle) with one-click test SOS broadcast (`POST /api/alerts/family-sos`) and a dedicated **Official Cyber & Helpline Quick Links** card (`tel:1930`, `https://cybercrime.gov.in`, `https://sancharsaathi.gov.in`).

---

## 4. Setup, Environment Configuration & Exact Commands to Run

### Prerequisites
- **Python 3.10+** (for FastAPI, scikit-learn, OpenCV, `google-genai`, and regression tests)
- **Node.js 18+** & **npm** (for React 19 + TypeScript + Vite frontend)
- *(Optional for live multilingual `.mp4`/audio transcription in Voice Guard)*: `GEMINI_API_KEY` placed inside `backend/.env`

### 1. Backend Environment & Installation
```powershell
cd c:\Users\VAJAYA\Desktop\KavachNet\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit backend/.env and set your GEMINI_API_KEY=... for Feature #2 Voice Guard STT
```

### 2. *(Optional)* Retrain Both Saved ML Classifiers From Datasets
```powershell
cd c:\Users\VAJAYA\Desktop\KavachNet\backend
python scripts/train_url_matter_model.py
python scripts/train_call_model.py
```

### 3. Start the FastAPI Backend Server (Port `8001`)
```powershell
cd c:\Users\VAJAYA\Desktop\KavachNet\backend
uvicorn main:app --host 127.0.0.1 --port 8001 --reload
```
Verify live health at: `http://127.0.0.1:8001/api/health`

### 4. Install & Start the Frontend Command Center (Port `5173`)
```powershell
cd c:\Users\VAJAYA\Desktop\KavachNet\frontend
npm install
npm run dev
```
Open: `http://localhost:5173` (Vite proxies `/api/*` directly to `http://127.0.0.1:8001`, and `frontend/src/services/api.ts` defaults to `http://127.0.0.1:8001/api`).

### 5. Run Verification & Regression Suites (70 Total Tests)
```powershell
# Backend syntax compilation check
cd c:\Users\VAJAYA\Desktop\KavachNet\backend
python -m py_compile main.py engines/*.py scripts/*.py tests/*.py

# Run all 4 regression test suites (22 + 14 + 20 + 14 = 70 tests)
python -m unittest tests.test_nlp_url_shield_regression -v
python -m unittest tests.test_voice_guard_regression -v
python -m unittest tests.test_visual_qr_shield_regression -v
python -m unittest tests.test_recovery_companion_regression -v

# Frontend TypeScript & production Vite build
cd c:\Users\VAJAYA\Desktop\KavachNet\frontend
npm run build
```

---

## 5. FastAPI Backend API Reference (All 20 Endpoints)

| # | Method & Path | Handler (`backend/main.py`) | Request Payload / Params | Core Engine Delegation & Purpose |
| ---: | --- | --- | --- | --- |
| 1 | `GET /api/health` | `health_check` (L216) | — | Returns engine status, `nlp_backend`, `gemini_api_configured`, `voice_transcription_mode` |
| 2 | `POST /api/scan/text-url` | `scan_text_url` (L246) | JSON `{ message, url }` | `NlpScamEngine` + `UrlEntropyEngine` heuristic/semantic baseline fusion |
| 3 | `POST /api/scan/voice` | `scan_voice` (L288) | Multipart `file`, `transcript`, `transcript_override`, `preset` | `VoiceGuardEngine.analyze_voice` + `CallAuthenticityClassifier` |
| 4 | `POST /api/scan/visual-qr` | `scan_visual_qr` (L366) | Multipart `file`, `context_text` | `VisualQrEngine.analyze` (Multi-QR, RapidOCR, ELA, Company/College RAG, ML) |
| 5 | `POST /api/scan/image-qr` | `scan_image_qr` (L391) | Multipart `file`, `preset` | Legacy `VisionElaEngine.analyze` JPEG ELA heatmap & QR payload check |
| 6 | `POST /api/scan/vision-ela` | `scan_vision_ela` (L477) | JSON `{ file_name, is_preset }` | Legacy camelCase ELA wrapper |
| 7 | `POST /api/evidence/seal` | `seal_evidence` (L508) | JSON `Dict[str, Any]` | `EvidenceVaultManager.seal_incident` canonical SHA-256 sealing |
| 8 | `POST /api/alerts/family-sos` | `send_family_sos` (L513) | JSON `{ contacts, reason }` | Simulated guardian SOS dispatch confirmation count |
| 9 | `GET /api/ml/status` | `ml_status` (L527) | — | `call_classifier.get_model_stats()` alias |
| 10 | `POST /api/ml/train` | `ml_train` (L532) | — | Retrains call classifier from `call_training_dataset.json` |
| 11 | `POST /api/ml/feedback` | `ml_feedback` (L537) | JSON `{ text, label }` | Appends call feedback & retrains call classifier |
| 12 | `POST /api/scan/url-matter` | `scan_url_matter` (L553) | JSON `{ text, url }` | Primary Feature #1 endpoint: `predict_url_matter` + `url_meta` enrichment |
| 13 | `GET /api/ml/url-matter-stats` | `url_matter_stats` (L580) | — | Returns CV + held-out metrics, top learned tokens, recent user samples |
| 14 | `POST /api/ml/train-url-matter` | `train_url_matter` (L585) | JSON `{ text, label, trap_type }` | Active learning upsert + atomic retrain of `url_matter_model.joblib` |
| 15 | `GET /api/ml/call-stats` | `call_ml_stats` (L601) | — | Returns `call_model_metrics.json` stats, fake/real tokens & recent samples |
| 16 | `POST /api/ml/train-call` | `train_call_ml` (L606) | JSON `{ text, label, trap_type }` | Active learning upsert (`4.0x` sample weight) + retrain of `call_verdict_model.joblib` |
| 17 | `POST /api/incident/investigate` | `investigate_incident` (L628) | JSON `IncidentInvestigateRequest` | Deterministic case ID, IOCs, urgency, 4-step timeline, checklist, 1930 draft |
| 18 | `POST /api/incident/evidence-hash` | `hash_incident_evidence` (L643) | Multipart `file`, `text_artifact`, `label` | In-memory SHA-256 calculation without persisting files on disk |
| 19 | `POST /api/incident/companion` | `ask_incident_companion` (L683) | JSON `IncidentCompanionRequest` | Context/progress-aware RAG AI companion (`pending_case_update` / `case_update_declined`) |
| 20 | `POST /api/incident/append-demand` | `append_incident_demand` (L711) | JSON `IncidentAppendDemandRequest` | Confirmation-gated follow-up scammer demand append preserving original timeline |

---

## 6. ML Pipelines, Calibration, Datasets & Verified Benchmark Metrics

### A. Feature #1 URL & Full Matter Classifier (`url-matter-ml-v3.r1-7c8905e1`)
- **Dataset (`backend/data/url_matter_dataset.json`):** `270` unique labeled samples (`246` seed + `24` user feedback; `130` Scam/Trap, `140` Safe/Official; class balance `0.4815`).
- **Held-Out Benchmark (`backend/data/url_matter_heldout_eval.json`):** `40` samples (`20` safe + `20` scam across `18` categories) with **`leakage_overlap_count: 0`**.
- **Pipeline Architecture (`build_url_matter_pipeline`):**
  - `FeatureUnion`: `word_tfidf` (`ngram_range=(1, 3)`, `sublinear_tf=True`, `token_pattern=r"(?u)\b[\w\-./:]+\b"`) + `char_tfidf` (`analyzer="char_wb"`, `ngram_range=(3, 5)`, `sublinear_tf=True`)
  - Classifier: `CalibratedClassifierCV(LogisticRegression(C=3.0, max_iter=1500, class_weight="balanced", random_state=42), method="sigmoid", cv=5)`
- **Saved Metrics (`backend/models/url_matter_metrics.json`, `trained_at_utc: 2026-12-13T11:55:01Z`):**
  - **5-Fold Stratified CV:** Accuracy `0.9556`, Precision `0.9214`, Recall `0.9923`, F1 `0.9556`, FPR `0.0786`, Brier `0.0333` (`TN=129, FP=11, FN=1, TP=129`).
  - **Zero-Overlap Held-Out Set:** Accuracy `0.95`, Precision `0.9091`, Recall `1.0`, F1 `0.9524`, FPR `0.1`, Brier `0.023` (`TN=18, FP=2, FN=0, TP=20`).

### B. Feature #2 Call Authenticity Classifier (`call-ml-v3`)
- **Dataset (`backend/data/call_training_dataset.json`):** `269` samples (`263` seed evaluated via Stratified K-Fold + `6` `user_feedback` weighted `4.0x` in final fit; `133` fake calls, `136` real calls across 7 trap/genuine categories).
- **Pipeline Architecture (`build_training_pipeline`):** `FeatureUnion` (`word` 1–3 n-grams + `char_wb` 3–5 n-grams) + `CalibratedClassifierCV(LogisticRegression(C=3.0, max_iter=1500, class_weight="balanced", random_state=42), method="sigmoid", cv=3)`.
- **Saved Metrics (`backend/models/call_model_metrics.json`, `trained_at_utc: 2026-12-13T11:26:30Z`):**
  - **Stratified K-Fold (263 seed rows):** Accuracy `0.981`, Precision `0.9771`, Recall `0.9846`, F1 `0.9808`.

### C. Local RAG Knowledge Bases
- **`backend/data/company_verification_kb.json`:** `10` major corporates (Amazon, Microsoft, Google, ServiceNow, Walmart, IBM, Zscaler, TCS, Infosys, SBI), `9` Indian academic/exam institutions (IITB, IITM, IITD, NITW, JNTUH, Osmania University, NPTEL/SWAYAM, AICTE/NTA/UGC, KL University), `10` trusted third-party registration/event platforms (`unstop.com`, `devfolio.co`, `eventbrite.com`, `lu.ma`, `meetup.com`, `konfhub.com`, `townscript.com`, `forms.gle`, `docs.google.com`, `allevents.in`), and `5` LinkedIn scam patterns.
- **`backend/data/recovery_companion_kb.json`:** `8` official Indian cybercrime & banking RAG documents covering I4C Helpline `1930`, NCRP `cybercrime.gov.in`, NPCI/RBI UTR dispute redressal, DoT Chakshu (`sancharsaathi.gov.in`), WhatsApp threats/digital arrest, fake job/internship fee containment, SHA-256 evidence preservation, and phishing/account compromise recovery.

---

## 7. Complete Line-by-Line Code Walkthrough — Backend

### `backend/requirements.txt` (L1–28) & `backend/.env.example` (L1–8)
- **`requirements.txt`:**
  - `L1–4`: FastAPI server core (`fastapi>=0.115.0`, `uvicorn[standard]>=0.32.0`, `pydantic>=2.10.0`, `python-multipart>=0.0.17`).
  - `L6–13`: NLP, URL & ML dependencies (`sentence-transformers>=3.3.0`, `scikit-learn>=1.5.0`, `joblib>=1.4.2`, `numpy>=2.1.0`, `python-whois>=0.9.4`, `tldextract>=5.1.3`).
  - `L14–16`: Computer vision & OCR (`opencv-python-headless>=4.10.0`, `pillow>=10.4.0`).
  - `L18–25`: Voice / `.mp4` processing & Multimodal STT (`google-genai>=1.0.0`, `httpx>=0.27.0`, `python-dotenv>=1.0.1`, `faster-whisper>=1.1.0`, `imageio-ffmpeg>=0.5.1`, `SpeechRecognition>=3.10.4`, `pydub>=0.25.1`).
  - `L26–28`: Optional libraries (`# librosa>=0.10.2`, `# soundfile>=0.12.1`, `# pyzbar>=0.1.9`).
- **`.env.example`:**
  - `L2`: `GEMINI_API_KEY=...` used by `voice_engine.py` for multilingual call transcription.
  - `L5`: `# KAVACHNET_GEMINI_MODEL=gemini-2.5-flash` optional model override.
  - `L8`: `# KAVACHNET_ALLOW_LOCAL_ASR_FALLBACK=0` disables heavy local Whisper/Google-SR unless explicitly set to `1`.

---

### `backend/main.py` (L1–727)
- **L1–25 (Imports & `.env` Bootstrap):** Imports FastAPI, Pydantic, `CORSMiddleware`, and `dotenv` helpers. Loops across `(_BACKEND_DIR.parent / ".env", _BACKEND_DIR / ".env")`, inspecting `dotenv_values` so only non-empty `.env` files override ambient shell variables via `load_dotenv(..., override=_non_empty)`.
- **L27–46 (Engine Imports):** Imports call classifier helpers, `EvidenceVaultManager`, `IncidentRecoveryEngine`, `RecoveryCompanionEngine`, `NlpScamEngine`, `UrlEntropyEngine`, `url_matter_classifier` helpers, `VisionElaEngine`, `VisualQrEngine`, and `VoiceGuardEngine`.
- **L48–76 (App, CORS & Singletons):** Creates FastAPI app (`version="1.1.0"`), enables `CORSMiddleware` for localhost/127.0.0.1 origins (`5173`/`5174` + regex `r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"`), and instantiates singletons (`visual_qr_engine = VisualQrEngine(ocr_timeout_sec=15.0)`, `incident_engine`, `recovery_companion`, etc.).
- **L78–90 (`_warmup_engines` Startup Hook):** Resolves `GEMINI_API_KEY` at server boot, logs status, and calls `voice_engine.preload_whisper()` only when `KAVACHNET_ALLOW_LOCAL_ASR_FALLBACK=1` or `KAVACHNET_ENABLE_LOCAL_ASR_FALLBACK=1`.
- **L92–213 (Schemas & Heuristic Helper Functions):** Defines `TextUrlScanRequest`, `VoiceScanRequest`, `VisionScanRequest`, `FamilySosRequest`, `_verdict_from_score` (`>=70` `CRITICAL SCAM`, `>=35` `SUSPICIOUS`, else `SAFE`), `_build_explanations` (synthesizes human-readable bullets from NLP scores, lexical flags, and domain age), and `_build_recommended_actions` (`dos`/`donts` by verdict and fake-internship category).
- **L216–243 (`GET /api/health`):** Computes active `voice_transcription_mode` (`"gemini_api"` | `"local_fallback"` | `"awaiting_gemini_api_key"`) and returns backend readiness metadata.
- **L246–285 (`POST /api/scan/text-url`):** Runs `NlpScamEngine.analyze_text` + `UrlEntropyEngine.analyze`, merges scores (capping benign messages with safe URLs `<= 18.0`), and attaches explanations/actions.
- **L288–363 (`POST /api/scan/voice`):** Reads optional `UploadFile` bytes cleanly, calls `voice_engine.analyze_voice(...)`, maps `ValueError -> 400` and unhandled errors -> `500`, and returns all 45 telemetry, ASR, prosody, ML/rule score, progression, and Q&A keys.
- **L366–388 (`POST /api/scan/visual-qr`):** Reads uploaded image bytes + optional `context_text` and delegates to `visual_qr_engine.analyze(...)`.
- **L391–505 (`POST /api/scan/image-qr`, `POST /api/scan/vision-ela`):** Legacy ELA heatmap endpoints delegating to `VisionElaEngine`.
- **L508–539 (`/api/evidence/seal`, `/api/alerts/family-sos`, `/api/ml/*`):** Seals incident hashes with `vault_manager`, echoes Guardian SOS dispatch counts, and exposes legacy `/api/ml/status`, `/train`, and `/feedback`.
- **L542–613 (`/api/scan/url-matter`, `/api/ml/url-matter-stats`, `/api/ml/train-url-matter`, `/api/ml/call-stats`, `/api/ml/train-call`):** Exposes Feature #1 prediction & active learning (`url_matter_classifier`) and Feature #2 stats & retraining (`call_classifier`).
- **L616–727 (`/api/incident/investigate`, `/api/incident/evidence-hash`, `/api/incident/companion`, `/api/incident/append-demand`):** Handles Feature #4 intake & IOC triage (`L628–640`), in-memory file/text SHA-256 hashing (`L643–671`), RAG AI companion queries (`L683–695`), and confirmation-gated follow-up scam demand appending (`L711–727`).

---

### `backend/engines/url_matter_classifier.py` (L1–1608)
- **L1–38 (Paths & Constants):** Resolves `url_matter_dataset.json`, `url_matter_heldout_eval.json`, `url_matter_model.joblib`, `url_matter_metrics.json`; defines `URL_EXTRACT_REGEX`, 4 `SCAM_TRAP_TYPES`, and 9 `SHORTENER_DOMAINS`.
- **L40–161 (Negation & Coercion Pattern Architecture):**
  - `L40–52`: Distinguishes `_SENSITIVE_ITEM_PATTERN` (includes `details` for disclaimers) from `_SENSITIVE_CORE_NO_GENERIC_DETAILS` (blocks false-positive credential triggers on words like `"account details"`).
  - `L54–63`: `_SAFETY_WARNING_RE` captures 5 prohibition templates (`never ask`, `never/do not share`, `keep confidential`, `never enter UPI PIN to receive`, `if anyone asks...`).
  - `L65–90`: `_REQUEST_MODIFIERS`, `_REQUEST_VERB_PATTERN`, `_ACTIVE_CRED_REQUEST_RE`, and `_AMBIGUOUS_SENSITIVE_TERM_RE` enable 3-state credential classification (`DETECTED`, `NOT_DETECTED`, `UNKNOWN`).
  - `L93–161`: Transactional bank notice patterns (`_TRANSACTIONAL_BANK_RE`), 8 suspension patterns, 11 urgency patterns, 2 payment-demand regexes, 6 coercion rules (`qr_collect`, `remote_access`, `group_or_no_interview`, `apk_file`, `reward_bait`, `extortion`), 13 Indian brand regexes, and `_SHARED_URL_ENGINE` (`whois_timeout_sec=0.8`).
- **L164–254 (Extraction & ML Pipeline):**
  - `extract_embedded_urls` (`L164–175`), `normalize_matter_payload` (`L178–186`), `_normalize_label` (`L189–197`), `_verdict_from_probability` (`L200–205`: `>=0.65` `SCAM_TRAP`, `>=0.38` `SUSPICIOUS`, else `SAFE`).
  - `build_url_matter_pipeline` (`L216–254`): `FeatureUnion(word_tfidf(1,3) + char_tfidf(char_wb 3,5))` -> `CalibratedClassifierCV(LogisticRegression(C=3.0, max_iter=1500, class_weight="balanced"), method="sigmoid", cv=5)`.
- **L257–499 (Metrics, Held-Out Eval & Atomic Save):**
  - `_extract_global_learned_features` (`L257–306`), `_collect_recent_samples` (`L309–324`), `_compute_classification_stats` (`L327–362`: computes accuracy, precision, recall, F1, FPR, Brier score, confusion matrix, and 3 calibration bins), and `evaluate_url_matter_on_heldout` (`L365–388`: checks zero-leakage `leakage_overlap_count`).
  - `train_and_save_url_matter_model` (`L391–499`): Computes Stratified K-Fold OOF metrics, fits full pipeline, evaluates held-out set, caches `scam_archetype_matrix`, increments revision (`url-matter-ml-v3.r{rev}-{digest}`), and atomically swaps `.joblib` and `metrics.json` via `.tmp` files.
- **L502–1112 (Evidence Grounding Engine):**
  - `_analyze_credential_intent` (`L516–590`): Evaluates clauses individually—first stripping `_SAFETY_WARNING_RE` spans, then matching `_ACTIVE_CRED_REQUEST_RE` into `otp_hits`, `upi_pin_hits`, `cred_hits`, and finally recording residual ambiguous terms so mixed messages never hide active requests and safety warnings never trigger theft alerts.
  - `_extract_input_evidence` (`L593–664`): Sets `is_url_only` when text has `<= 4` non-URL words; extracts URL/brand/shortener/coercion hits.
  - `_build_structured_evidence` (`L667–1112`): Emits 8 explicit status records (`credential_request`, `otp_request`, `upi_pin_request`, `account_suspension`, `urgency`, `payment_demand`, `url_reputation`, `safety_warning`), strictly positive `detected_evidence`, separate `general_risk_indicators`, realistic `reality_check`, and `recommended_actions`.
- **L1115–1608 (`UrlMatterClassifier` & Active Learning APIs):**
  - `detect_trap_type` (`L1169–1215`), `_extract_learned_signals` (`L1217–1269`), `find_user_feedback_match` (`L1271–1321`: `>= 0.88` cosine match against `user_feedback` rows).
  - `predict` (`L1323–1510`): Scores matter & each URL independently, then applies strict verdict precedence: exact `user_match` override (`>=0.86` / `<=0.14`) -> URL-only calibration -> mixed matter fusion (protecting transactional/safety messages with zero risk hits `<=0.14`, forcing `UNKNOWN` on ambiguous/unverified URL inputs, and downgrading `SAFE` if any URL is non-`BENIGN`).
  - `train_on_url_matter_feedback` (`L1528–1608`): Upserts feedback into `url_matter_dataset.json`, retrains atomically, and hot-reloads the singleton `url_matter_classifier`.

---

### `backend/engines/url_engine.py` (L1–457)
- **L1–104:** Imports `ipaddress`, `math`, `ThreadPoolExecutor`, `tldextract`; defines `SUSPICIOUS_TLDS` (`.xyz`, `.top`, `.click`, `.tk`, `.gq`, `.zip`, `.club`), `RESERVED_DOCUMENTATION_DOMAINS`, `AUTH_PATH_KEYWORDS`, 26 `BRAND_TOKENS`, 44 official `ALLOWLISTED_DOMAINS`, and `URL_EXTRACT_REGEX`.
- **L107–151 (`_split_domain_parts`):** Uses offline `tldextract.TLDExtract(suffix_list_urls=None)` with `.in` second-level TLD handling (`co.in`, `gov.in`, `ac.in`, etc.) so spoofed domains like `google.com.fake-site.example` resolve registered domain `fake-site.example` and fail the allowlist.
- **L154–236 (`UrlEntropyEngine` Core Helpers):** Computes base-2 Shannon entropy (`L161–169`), deduplicated URL extraction (`L171–187`), timeout-bounded WHOIS lookup skipping reserved domains/`KAVACHNET_DISABLE_WHOIS=1` (`L189–227`), and IPv4/IPv6 detection (`L229–236`).
- **L238–423 (`_inspect_single_url`):**
  - HTTPS allowlisted domain -> `BENIGN` (`risk_score=4.0`, `domain_age_days=3650`, `VERIFIED_OFFICIAL_DOMAIN`). Non-HTTPS allowlisted -> `SUSPICIOUS` (`28.0`).
  - Non-allowlisted URLs accumulate structural points (capped `99.0`): `@` redirect (`+34`), raw IP (`+38`), suspicious TLD (`+28`), brand token mismatch (`+38`), subdomain TLD spoof (`+28`), excessive subdomains (`+14`), high entropy (`>=4.15` `+22`, `>=3.75` `+6`), plain `http://` + auth path (`+24`) / plain `http://` (`+10`), domain age `<30` days (`+30`). Maps to `MALICIOUS`, `SUSPICIOUS`, or `UNKNOWN`.
- **L425–457 (`analyze`):** Aggregates `urls_analyzed`, `max_entropy`, `domain_age_days`, `lexical_flags`, and `url_risk_score`.

---

### `backend/engines/nlp_engine.py` (L1–588)
- **L21–163 & L321–347:** Defines `INDIAN_SCAM_CORPUS` (8 canonical Indian scam templates including 2 `FAKE_JOB_INTERNSHIP_SCAM` entries), `URGENCY_FEAR_PATTERNS` (29 rules), `ACTION_COERCION_PATTERNS` (40 rules), `AUTHORITY_PATTERNS` (19 rules), and `BENIGN_BANK_DISCLAIMER_REGEX`.
- **L166–318 (`build_call_guidance`):** Generates targeted `questions_to_ask` (up to 4), `reality_check`, and `end_of_call_actions` grounded in 10 detected claim categories (WhatsApp/Telegram group invites, add-friends referral traps, scarcity pressure, fees, job claims, links/APKs, authority claims, secrecy, QR/UPI, OTP/KYC), with explicit guard if transcript speech is empty.
- **L350–588 (`NlpScamEngine`):** Implements 3-tier initialization (`SentenceTransformer("all-MiniLM-L6-v2", local_files_only=True)` -> `sklearn` char_wb TF-IDF -> pure-Python 4-gram cosine fallback) and scores messages through non-threat suppression (`BENIGN_BANK_DISCLAIMER_REGEX` clears `"otp"` false positives when `urgency_score == 0.0`, capping non-threat risk `<= 18.0`) vs. weighted threat fusion (`0.38*semantic + 0.32*urgency + 0.30*impersonation` with combination boosts up to `99.0`).

---

### `backend/engines/voice_engine.py` (L1–1818)
- **L1–105:** Imports `call_classifier` and `nlp_engine.build_call_guidance`; defines `PRESET_TRANSCRIPT`, 14 `IMPERSONATION_PATTERNS`, 38 `COERCION_ISOLATION_PATTERNS`, `UPI_REGEX`, and `PHONE_REGEX`.
- **L108–489 (Media Parsing & FFmpeg Pipelines):**
  - Parses ISO-BMFF `mvhd` boxes for fast `.mp4` duration (`L130–147`), runs `ffprobe` (`L150–190`), and walks a 6-tier prosody cascade (`L192–328`).
  - `_extract_wav_with_ffmpeg` (`L331–407`) creates normalized 16 kHz mono WAV (`dynaudnorm=f=150:g=15`), and `_extract_mp3_with_ffmpeg` (`L410–489`) produces compact 32 kbps MP3 for fast Gemini Multimodal upload.
- **L491–1274 (Multilingual Transcription & Fallback):**
  - `_get_cached_whisper_model` (`L491–516`): loads `faster_whisper` (`int8`, multilingual `small`/`base`/`tiny`).
  - `_romanize_indic_text` (`L525–627`) & `_collapse_repeated_phrases` (`L756–775`): pure-Python Telugu/Devanagari phonetic transliteration & repetition-loop cleanup.
  - `_transcribe_with_gemini_api` (`L813–1058`): sends 32 kbps MP3 (inline `<= 15 MB` or Files API upload with 35s polling) across fallback candidate Gemini Flash models via `google-genai` SDK (`temperature=0.0`, `thinking_budget=0`) with direct `httpx` REST fallback.
  - `_try_transcribe_audio` (`L1060–1274`): skips silent tracks (`rms < 0.0012`), runs Gemini API, and invokes Whisper + 22s chunked Google `SpeechRecognition` (`te-IN`/`en-IN`) only when `KAVACHNET_ALLOW_LOCAL_ASR_FALLBACK=1`.
- **L1277–1818 (`_segment_transcript`, `analyze`, `analyze_voice`):** Strips negated safety clauses before matching coercion keywords, estimates WPM and acoustic urgency, delegates verdict/evidence/progression/Q&A to `predict_call_authenticity`, extracts IOCs (`upi_ids`, `phones`, `urls`), and builds structured `VoiceGuardEngine` responses.

---

### `backend/engines/call_classifier.py` (L1–2039)
- **L1–90:** Configures `call_training_dataset.json`, `call_samples.json`, `call_verdict_model.joblib`, `call_model_metrics.json`; defines 4 fake trap types, 3 genuine trap types, `KNOWN_PORTALS` (8 portals), and `KNOWN_COMPANIES` (20 enterprises).
- **L92–163 (Negation Sanitizer `_strip_negated_safety_phrases`):** Handles Oxford commas, pluralized nouns, pre/post-negation (`"never ask for OTPs, UPI PINs, payments, security deposits, or QR scans"`), zero-cost confirmations (`"no fee required"`), and hypothetical warnings (`"if anyone asks..."`) while preserving contrast assertions after `but`/`however`/`except`/`instead`.
- **L166–690 (`_extract_call_context_entities`, `_analyze_intent_and_escalation`):** Identifies authentic hiring/service/casual markers alongside 8 high/medium escalation triggers (`upfront_fee`, `task_group_referral`, `direct_offer_no_interview`, `otp_credential_request`, `upi_pin_qr_trap`, `remote_access_request`, `authority_impersonation_coercion`, `artificial_urgency`).
- **L693–1139 (Audit Trail, Progression & Trap-Check Questions):** Builds 8-indicator `structured_evidence`, independent 3-stage `call_progression` (`Opening Hook`, `Core Discussion`, `Final Ask / Escalation`), and tailored `questions_to_ask` with `safe_reply` vs. `scammer_reply` comparisons.
- **L1142–1585 (`build_training_pipeline`, `train_and_save_model`, Risk Calibration):** Trains `call-ml-v3` with `sample_weight=4.0` on `user_feedback` rows, computes Stratified K-Fold CV over seed rows, and defines `_compute_rule_risk_score`.
- **L1588–2039 (`CallAuthenticityClassifier` & Public APIs):** Implements no-speech `UNABLE_TO_VERIFY`, vague/short outreach `NEEDS_CONTEXT` gating, user-feedback deduplicating override (`train_call_feedback`), and `predict_call_authenticity`.

---

### `backend/engines/vision_qr_engine.py` (L1–2655) & `vision_ela_engine.py` (L1–432)
- **`vision_qr_engine.py`:**
  - `L1–256`: Imports CV/ML/URL helpers; defines `SHORTENER_DOMAINS` (12), `GOOGLE_FORM_DOMAINS`, 34 `EXPLICIT_SCAM_PATTERNS`, 11 college notice hints, 10 benign resource hints, 27 official claim hints, 5 `INSTITUTIONAL_CONTEXT_KEYWORDS` maps, `DEFAULT_THIRD_PARTY_PLATFORMS` (10), and institution regexes.
  - `L259–538 (Multi-QR Cascade)`: Decodes images via `cv2.imdecode` / Pillow (`L300–324`) and runs 5-pass multi-QR detection (`_detect_qr_with_status`, `L326–532`: full BGR/Gray/2x -> iterative polygon masking up to 5 loops -> binary-inverse threshold contours top 12 ROIs -> 2x2 quadrants -> residual finder pattern counter) so multiple QR codes decode cleanly without overwriting one another.
  - `L540–767 (`_classify_qr_items`):** Inspects each decoded QR independently (`upi://` collect `0.90` vs pay `0.56`, URL analysis + `GOOGLE_FORM_DOMAINS` ownership tagging + `SHORTENER_DOMAINS`, or plain-text UPI parsing) while recording `redirect_followed=False` honesty flags.
  - `L769–1175 (OCR, URL Evidence, ELA Forensics):** Runs bounded RapidOCR on a 2-worker `ThreadPoolExecutor` (`L769–839`), builds 6-category URL domain taxonomy (`OFFICIAL_COLLEGE_DOMAIN`, `VERIFIED_OFFICIAL_DOMAIN`, `THIRD_PARTY_REGISTRATION_PLATFORM`, etc., `L841–1001`), calls `VisionElaEngine._compute_ela` (`L1003–1046`), and extracts negation-aware OCR scam indicators (`L1048–1175`).
  - `L1177–1630 (`_retrieve_company_check`):** Executes RAG lookup across `company_verification_kb.json`, preventing `"Google Forms"` text from triggering fake `"Google"` hiring impersonation and firing LinkedIn scam rules (`google_forms_big_tech_lure`, `shortened_redirect_link`, `whatsapp_telegram_funnel`, `upfront_fee_or_training_deposit`, `brand_domain_qr_mismatch`).
  - `L1632–2655 (`analyze`):** Runs empty/corrupt guards, multi-QR + OCR + ELA + ML inference (`predict_url_matter` + `find_user_trained_match`), enforces policy gates (user-trained `SAFE` similarity alone sets `similarity_is_proof=False` and yields `NEEDS_CONTEXT` when company/college proof is missing), and constructs 7 `evidence_items` plus `verdict_explanation`.
- **`vision_ela_engine.py`:** Implements synthetic GPay receipt generation (`L75–122`), JPEG Q90 Error Level Analysis with JET heatmap PNG encoding and hotspot bounding boxes (`L124–206`), single/multi QR + `pyzbar` fallback (`L208–308`), and unified receipt risk scoring (`L310–432`).

---

### `backend/engines/incident_recovery_engine.py` (L1–587), `recovery_companion_engine.py` (L1–700) & `evidence_vault.py` (L1–24)
- **`incident_recovery_engine.py`:**
  - `L11–56`: 7 IOC regexes (`URL_REGEX`, `EMAIL_REGEX`, `UPI_REGEX`, `PHONE_REGEX`, `UTR_NUMERIC_REGEX`, `UTR_PREFIXED_REGEX`, `HANDLE_REGEX`), 5 `SCAM_TYPE_LABELS`, and `_parse_amount`.
  - `L58–239`: `_extract_iocs` (deduplicates IOCs without leaking email domains into URLs or 10-digit phones into 12-digit UTRs), `_determine_urgency` (`CRITICAL`/`HIGH`/`ELEVATED` with non-guaranteed 1930 language), and `_build_checklist` (dynamic steps including non-guaranteed `chk-1930-call`, `chk-bank-freeze`, `chk-ncrp-portal`, `chk-chakshu`, `chk-sha256-proof`).
  - `L241–455`: `_build_complaint_draft` (conditional Section 4 SHA-256 hash list + conditional declaration that never claims attachment when 0 hashes exist + Section 6 non-guaranteed 1930 relief wording) and `investigate` (deterministic `KN-CASE-<sha256[:8]>` ID + 4-step timeline).
  - `L457–587`: `append_demand(..., confirmed=False)` returns an unmodified `copy.deepcopy` if unconfirmed, or preserves every original timeline step verbatim while appending a `FOLLOW-UP DEMAND` step, merging IOCs, and regenerating the draft cleanly; `hash_evidence` computes in-memory SHA-256 + UTC timestamp.
- **`recovery_companion_engine.py`:**
  - `L13–199`: Fits `TfidfVectorizer(ngram_range=(1, 2), stop_words="english")` over `recovery_companion_kb.json`, blends TF-IDF + topic hits + `scam_doc_map` priority in `retrieve_sources`, infers completed checklist items from user statements (`_infer_completed_from_text`), and spots missing intake fields (`_build_missing_case_info`).
  - `L201–700 (`ask`):** Routes questions cleanly across Route 0A (decline follow-up case update -> `case_update_declined=True`), Route 0B (additional scammer demand -> recognizes active `case_id`, instructs stopping payments, builds `pending_case_update` confirmation proposal without mutating data), Route 1 (capability boundary rejecting refund/freeze guarantees), Route 2 (`information_unavailable=True` for out-of-KB policies), Route 3 (UTR breakdown), Route 4 (1930/NCRP progress-aware steps), Route 5 (draft & evidence preservation), and Route 6 (category/hygiene guidance using exact non-guaranteed 1930 text).
- **`evidence_vault.py`:** Uses canonical `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)` to produce deterministic SHA-256 `sha256Hash` seals with UTC timestamps.

---

### `backend/scripts/*` & `backend/tests/*`
- **`scripts/train_url_matter_model.py` (L1–48)** & **`scripts/train_call_model.py` (L1–55):** CLI entry points adding `BACKEND_DIR` to `sys.path`, training both models, printing CV + held-out stats, and smoke-testing authentic vs. deposit-trap interview transcripts.
- **`tests/test_nlp_url_shield_regression.py` (L1–361, 22 tests):** Covers bank credential phishing, anti-OTP disclaimers, explicit OTP/UPI PIN theft, allowlist vs. lookalike host rejection, HTTP/unknown URL triage, 12 granular credential-intent edge cases, `/api/scan/url-matter` endpoints, and live active-learning persistence/restoration.
- **`tests/test_voice_guard_regression.py` (L1–280, 14 tests):** Covers genuine HR interviews vs. deposit traps, OTP/UPI-PIN/QR without deposit, vague short calls (`NEEDS_CONTEXT`), Oxford-comma negations, hypothetical warnings, WhatsApp group scams, stale-cache absence, and active-learning label flips with cleanup.
- **`tests/test_visual_qr_shield_regression.py` (L1–675, 20 tests):** Synthesizes single and multi-QR PNGs (`2`, `3`, `4` QRs), validates Google + `forms.gle` distinction (`Google Forms (Google LLC)`), `iitb.ac.in`/`nitw.ac.in` vs. `unstop.com`/`forms.gle` vs. impersonated college links, simulated OCR timeout (`TIMEOUT`), corrupt images, anti-SAFE-override rules (`DOES_NOT_ESTABLISH` -> `NEEDS_CONTEXT`), simulated backend restarts, and `/api/scan/visual-qr` AST contracts.
- **`tests/test_recovery_companion_regression.py` (L1–301, 14 tests):** Covers context-aware UPI/fake-job advice, missing UTR honesty, progress-aware 1930 completion tracking, SHA-256 evidence sync, out-of-KB boundary refusal, capability boundaries, zero-hash vs. hashed draft integrity (`test_10`–`test_11`), non-guaranteed 1930 lien wording across all layers (`test_12`), confirmed ₹5,000 kit-fee append preserving original timeline (`test_13`), and declined update immutability (`test_14`).

---

## 8. Complete Line-by-Line Code Walkthrough — Frontend

### Build Configuration, Root Entry & Utilities
- **`frontend/package.json` (L1–25):** Declares ESM module type (`L5`), `dev`/`build`/`preview` scripts (`L6–10`), runtime packages (`react ^19.0.0`, `react-dom ^19.0.0`, `lucide-react ^0.469.0`, `L11–15`), and Vite 6 + Tailwind v4 + TypeScript ~5.7.2 dev tooling (`L16–24`).
- **`frontend/vite.config.ts` (L1–16):** Registers `@vitejs/plugin-react` and `@tailwindcss/vite` (`L6`), sets dev server port `5173` (`L8`), and configures `/api` proxy forwarding to `http://127.0.0.1:8001` (`changeOrigin: true`, `L9–14`).
- **`frontend/index.html` (L1–18):** Sets `<html lang="en" class="dark">`, loads Google Fonts (`Inter`, `JetBrains Mono`, `Plus Jakarta Sans`, `L7–12`), sets dark canvas `#060B19` (`L14`), mounts `#root` (`L15`), and loads `/src/main.tsx` (`L16`).
- **`frontend/tsconfig.json` (L1–7), `tsconfig.app.json` (L1–22), `tsconfig.node.json` (L1–20), `src/vite-env.d.ts` (L1):** Enforces `strict: true`, `noUnusedLocals`, `noUnusedParameters`, `noFallthroughCasesInSwitch`, and Vite client ambient definitions across `src/` and `vite.config.ts`.
- **`frontend/src/main.tsx` (L1–10):** Mounts `<StrictMode><App /></StrictMode>` onto `document.getElementById('root')` and imports `./index.css`.
- **`frontend/src/index.css` (L1–102):** Loads Tailwind v4 (`L1`), defines `@theme` font variables (`L3–7`), draws multi-radial `#060B19` cyber background (`L9–19`), defines `.kavach-card`, `.kavach-card-hover`, `.kavach-grid-bg` (`L22–44`), custom dark scrollbars (`L47–63`), `pulse-ring` & `scan-line` animations (`L65–95`), and clean white `@media print` styling (`L97–102`).
- **`frontend/src/utils/crypto.ts` (L1–78):**
  - `generateSha256(payload)` (`L5–37`): Asynchronous Web Crypto `window.crypto.subtle.digest('SHA-256', ...)` with deterministic 64-hex fallback for insecure origins.
  - `calculateShannonEntropy(input)` (`L42–58`): Computes bits/character hostname randomness rounded to 2 decimals.
  - `extractIndicators(text)` (`L60–74`): Deduplicated regex extraction for URLs, UPI handles, and 10-digit Indian mobile numbers.
  - `formatUtcTimestamp(date)` (`L76–78`): Formats timestamps as `YYYY-MM-DD HH:MM:SS UTC`.

---

### `frontend/src/types/kavach.ts` (L1–697)
- **L1–15 (Core Navigation & Verdict Types):** `NavView` (`'dashboard' | 'scanner' | 'assistant' | 'contacts'`), `AssistantTab`, `ScannerTab` (`'nlp' | 'voice' | 'vision' | 'fusion'`), `VerdictLevel` (`'SAFE' | 'SUSPICIOUS' | 'CRITICAL SCAM' | 'UNVERIFIED' | 'NEEDS_CONTEXT' | 'UNKNOWN'`), `LanguageCode` (`'en' | 'te'`).
- **L17–136 (Feature #1 & Evidence Telemetry):** `ShieldEngine`, `LearnedFeatureToken`, `RecentTrainedSample`, `UrlMatterMetrics`, `UrlMatterTrainingStatus`, `ExtractedUrlScore`, `EvidenceIndicatorItem` (`DETECTED | NOT_DETECTED | UNKNOWN`), `NlpAnalysisResult`.
- **L138–237 (Feature #2 Voice Guard DTOs):** `VoiceTranscriptSegment`, `CallProgressionStage`, `TrapCheckQuestion`, `CallMlMetrics`, `VoiceAnalysisResult`.
- **L239–475 (Feature #3 Visual & QR Shield DTOs):** `TamperRegion`, `QrDecodedItem`, `QrEvidenceAudit`, `UrlAnalysisEvidenceItem`, `OcrTextIndicatorItem`, `OcrEvidenceAudit`, `ImageForensicsEvidence`, `VisualVerdictExplanation`, `VisualMlClassification`, `VisualVerificationResult`, `InstitutionalVerificationAudit`, `CompanyVerificationCheck`, `VisionAnalysisResult`, `UnifiedScanResult`.
- **L477–533 (Evidence Vault, Contacts & Co-Pilot Types):** `EvidenceRecord`, `TrustedContact`, `BilingualInstruction`, `CopilotMessage`.
- **L535–697 (Feature #4 Incident Investigation & Companion Types):** `IncidentScamType`, `IncidentInvestigatePayload`, `IncidentTimelineStep`, `IncidentChecklistItem`, `IncidentFollowUpDemand`, `IncidentInvestigationResult`, `PendingCaseUpdateProposal`, `AppendIncidentDemandPayload`, `IncidentEvidenceHashItem`, `RecoveryCompanionSource`, `RecoveryCompanionResponse` (includes `pending_case_update` and `case_update_declined`), and `RecoveryCompanionChatMessage` (tracks `caseUpdateDecision: 'pending' | 'confirmed' | 'declined'`).

---

### `frontend/src/data/presets.ts` (L1–552)
- **L10–51 (`SHIELD_ENGINES`):** Metadata for the 4 active shield engines displayed on the dashboard (`nlp`, `voice`, `vision`, `url`).
- **L53–84 (`NLP_PRESETS`):** 5 Indian scam/safe test presets (`digitalArrest`, `fakeSbiKyc`, `fakeInternship`, `paidCourseTrap`, `safeOfficial`).
- **L86–127 (`VOICE_PRESET`):** CBI/TRAI Digital Arrest sample call transcript + 4 timestamped segments.
- **L129–170 (`VISION_PRESET`):** Synthetic tampered GPay receipt reference + 3 hotspot bounding boxes.
- **L172–288 (`INITIAL_EVIDENCE_VAULT`, `INITIAL_TRUSTED_CONTACTS`):** 4 pre-sealed evidence records (`KN-INC-2026-0941` through `0914`) and 3 default family guardian contacts (`fam-1` to `fam-3`).
- **L290–552 (`COPILOT_SCENARIOS`):** 4 complete English + Telugu (`te`) scam intervention playbooks (`digital-arrest`, `qr-receive`, `anydesk`, `group-internship`).

---

### `frontend/src/services/api.ts` (L1–2384)
- **L43–50 (`API_BASE` Normalization):** Resolves `VITE_API_BASE_URL` or `VITE_API_URL`, defaulting cleanly to `'http://127.0.0.1:8001/api'`.
- **L221–789 (Feature #1 Client & Offline Fallbacks):**
  - `extractUrlsFromText` (`L221–234`)
  - `fetchUrlMatterStats` (`L272–285`: `GET /ml/url-matter-stats`) & `trainUrlMatterModel` (`L287–293`: `POST /ml/train-url-matter`)
  - `analyzeUrlMatter` (`L305–534`: `POST /scan/url-matter`, 8s timeout, maps backend ML + `url_meta` + evidence audit cleanly, with deterministic offline heuristic fallback setting `isFallback: true`)
  - `analyzeNlpAndUrl` (`L536–789`: `POST /scan/text-url`, 2.2s timeout, with offline fallback)
- **L867–1482 (Feature #2 & Feature #3 Multipart Clients):**
  - `analyzeVoiceCall` (`L867–1305`: `POST /scan/voice`, 180s timeout for multi-minute audio/MP4 transcription; real file errors return honest `UNVERIFIED` without faking results, while sample presets retain offline preview fallback)
  - `analyzeVisualQr` (`L1347–1482`: `POST /scan/visual-qr`, 25s timeout; maps full multi-QR, OCR, ELA, URL, ML vs. RAG verification audits cleanly, returning honest `UNVERIFIED` on backend failure)
- **L1484–1992 (Co-Pilot Language Matcher, Vault, SOS & ML Training Endpoints):**
  - `detectInputLanguageLabel` (`L1484–1496`: Telugu/Hindi/Tanglish/English detector) & `matchCopilotInstruction` (`L1515–1848`)
  - `createEvidenceRecord` (`L1850–1884`: Web Crypto SHA-256 + `POST /evidence/seal`) & `dispatchFamilySos` (`L1886–1895`: `POST /alerts/family-sos`)
  - `fetchMlModelStatus` (`L1909–1922`), `submitMlFeedback` (`L1924–1943`), `retrainMlModel` (`L1945–1959`), `fetchCallMlStats` (`L1971–1984`), `trainCallModel` (`L1986–1992`)
- **L1994–2384 (Feature #4 Incident & Recovery Companion Clients):**
  - `investigateIncident` (`L1994–2199`: `POST /incident/investigate`, 12s timeout; deterministic offline fallback includes non-guaranteed 1930 wording and conditional Section 4 + closing SHA-256 declaration)
  - `hashIncidentEvidence` (`L2201–2249`: `POST /incident/evidence-hash` with in-browser `crypto.subtle.digest` fallback)
  - `askRecoveryCompanion` (`L2251–2291`: `POST /incident/companion`, 12s timeout, returns clear error when unreachable without fabricating RAG citations)
  - `appendIncidentDemand` (`L2293–2384`: `POST /incident/append-demand`, 10s timeout; deterministic offline fallback appends new IOCs and timeline step without modifying original timeline steps, leaving case untouched if `!confirmed`).

---

### `frontend/src/App.tsx` (L1–178) & Components (`frontend/src/components/*`)
- **`App.tsx` (L1–178):**
  - `L27–39`: Holds `activeView`, `scannerTab`, `evidenceRecords`, `contacts`, `sosModalOpen`, and `reportModalRecord`.
  - `L41–118`: Implements navigation handlers (`handleLaunchScanner`, `handleOpenAssistant`), vault saving (`handleSaveScanToVault` dispatching `createEvidenceRecord`), SOS dispatching (`handleTriggerFamilySos`), and contact CRUD.
  - `L120–175`: Wraps active route (`DashboardView`, `ScannerView`, `IncidentRecoveryView`, `ContactsView`) inside `<LayoutShell>`, plus renders `<EmergencySosModal>` and `<Report1930Modal>`.
- **`LayoutShell.tsx` (L1–238):** Defines the 4-route `NAV_ITEMS` sidebar (`L22–52`), mobile drawer (`L168–185`), sticky `"KavachNet Shield Active"` status bar (`L190–229`), and Emergency 1930 SOS trigger (`L150–156`, `L219–226`).
- **`RadialGauge.tsx` (L1–98):** Smoothly animates SVG circular stroke dashoffset via `requestAnimationFrame` (`L20–25`), switching semantic color thresholds between `'safety'` (`>=80` green, `>=50` amber, `<50` red) and `'risk'` (`>=70` red, `>=35` amber, `<35` green) modes (`L32–41`).
- **`SeverityBadge.tsx` (L1–72):** Renders stylized `sm`/`md`/`lg` status pills (`L57–62`) for all 6 `VerdictLevel` states (`L14–54`).
- **`EmergencySosModal.tsx` (L1–187):** Modal triggered by the header/sidebar SOS button offering `tel:1930` direct call (`L75–94`), NCRP portal link (`L96–127`), Family Guardian broadcast trigger (`L130–163`), and quick jump to the Recovery Assistant (`L165–182`).
- **`Report1930Modal.tsx` (L1–248):** Renders a printable NCRP 1930 complaint dossier (`L94–207`) with `.txt` download (`handleDownloadTxt`, `L26–62`), `window.print()`, and 1930-filed status toggle (`L212–244`).

---

### Pages (`frontend/src/pages/*`)
- **`DashboardView.tsx` (L1–411):**
  - `L41–96` & `L133–185`: 4 quick-action feature cards (**NLP & URL Shield**, **Voice Guard**, **Visual & QR Shield**, **Incident & Recovery Assistant**) jumping straight to each workspace/tab.
  - `L188–259`: Hero status card with `<RadialGauge>` (`92/100`) and 4 active AI engine cards.
  - `L262–333`: Visual 3-stage scam lifecycle bar (`BEFORE` -> `DURING` -> `AFTER`).
  - `L338–408`: Recent SHA-256 sealed telemetry feed (`recentEvidence.slice(0, 4)`) with one-click `1930 Report` preview.
- **`ScannerView.tsx` (L1–2,743):**
  - `L58–126` & `L129–133`: Manages Tab A (`smsText`, uploaded `.txt/.eml/.html`, `urlMatterStats`, `showTrainingProof`), Tab B (audio/MP4 `File` + preview URL, `editableCallMatter`, `callMlStats`, `showCallQuestions`), Tab C (image `File` + preview URL, `visionTrainingStatus`, collapsible evidence drawer `showVisualEvidenceBreakdown`), Tab D (`latestFusion`), and vault saving.
  - `L137–533`: Handlers for Tab A inference & retraining (`handleRunNlp`, `handleTrainUrlMatter`), Tab B media selection/upload/re-analysis/training (`handleRunVoice`, `handleReanalyzeCallMatter`, `handleTrainCallModel`), Tab C image scan & training (`handleRunVision`, `handleTrainVisualMatter`), and vault sealing (`handleSaveVault`).
  - **Tab A (`L647–1147`):** Clean input textarea, auto-extracted URL pills, verdict/probability summary, per-URL table, structured evidence & general risk indicators, **Mark & Train Scam/Safe** feedback buttons, and **Model Training Proof** modal (`L996–1145`).
  - **Tab B (`L1150–1838`):** Media upload/dropzone with inline `<video controls>` or `<audio controls>`, editable **Call Matter**, verdict badge, **3-Stage Call Progression Timeline**, Why-Fake vs. Authentic breakdown, collapsible **Trap-Check Questions**, End-of-Call checklist, **Mark & Train Fake/Real Call**, and **Call Model Training Proof** modal (`L1690–1836`).
  - **Tab C (`L1841–2626`):** Image uploader + preview, **Verdict/Confidence/Risk Score**, collapsible **Visual & QR Evidence Breakdown** separating ML classification from RAG verification, verdict rationale, 7-item evidence matrix, URL audit, OCR & ELA forensics, **Decoded QR Payloads & Extracted Text**, **Company/Institution Claim Check**, and **Train URL & Visual Matter** buttons with 5-step training status badges.
  - **Tab D (`L2629–2740`):** Multi-modal fused `<RadialGauge mode="risk">`, weighted modality breakdown, Do's/Don'ts, **Save to Vault**, and **Escalate to Recovery Assistant**.
- **`IncidentRecoveryView.tsx` (L1–1,333):**
  - `L34–170`: One-click `SAMPLE_INCIDENTS` presets (`upi_fraud`, `internship_fee`), state hooks, companion chat auto-scroll, and `buildSyncedDraft` (dynamically keeping Section 4 hashes, `[DONE]` containment steps, and the closing SHA-256 attachment sentence consistent whenever evidence hashes change).
  - `L172–491`: Case investigation (`handleRunInvestigation`), file/text SHA-256 hashing (`handleEvidenceFile`, `handleHashTextArtifact`), `.txt`/`.json` dossier export (`handleDownloadReport`, `L273–343`), AI companion chat (`handleAskCompanion`, `L377–440`), checklist completion sync (`handleApplySuggestedSteps`), and follow-up scammer demand confirmation (`handleCaseUpdateDecision`, `L442–480`).
  - `L521–777`: Section 1 Incident Intake Form + Section 2 Structured Timeline & Extracted IOCs grid.
  - `L781–1096`: AI Recovery Companion RAG chat panel with clickable prompt chips, active case badge, completed-step sync banner, inline **Confirm & Append to Case** / **Decline (Keep Original)** follow-up demand controls, verified official RAG source links, and safety boundary notices.
  - `L1101–1329`: Section 3 Interactive Checklist, Section 4 In-Memory SHA-256 Evidence Hash Log, and Section 5 Ready-to-File Complaint Draft editor with Copy / `.txt` / `.json` export.
- **`ContactsView.tsx` (L1–363):** Manages adding/pausing/removing trusted guardian contacts (`L43–64`, `L103–263`), test SOS broadcast (`L70–99`), and **Official Cyber & Helpline Quick Links** (`tel:1930`, `https://cybercrime.gov.in`, `https://sancharsaathi.gov.in`, `L267–360`).
- **`CopilotView.tsx` (L1–1,052) & `EvidenceVaultView.tsx` (L1–189):** Retained standalone views on disk implementing Web Speech API voice readout/mic input (`te-IN`/`en-IN`), bilingual Telugu/English Co-Pilot cards, and filterable Evidence Vault lookup (superseded in primary navigation by the integrated **Incident & Recovery Assistant** route).
