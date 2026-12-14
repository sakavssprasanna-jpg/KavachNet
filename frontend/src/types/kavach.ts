export type NavView = 'dashboard' | 'scanner' | 'assistant' | 'contacts';

export type AssistantTab = 'investigate' | 'triage' | 'vault';

export type ScannerTab = 'nlp' | 'voice' | 'vision' | 'fusion';

export type VerdictLevel =
  | 'SAFE'
  | 'SUSPICIOUS'
  | 'CRITICAL SCAM'
  | 'UNVERIFIED'
  | 'NEEDS_CONTEXT'
  | 'UNKNOWN';

export type LanguageCode = 'en' | 'te';

export interface ShieldEngine {
  id: string;
  name: string;
  subtitle: string;
  modelTag: string;
  status: 'Active' | 'Monitoring' | 'Calibrated';
  accuracy: string;
  latencyMs: number;
  scansToday: number;
}

export interface LearnedFeatureToken {
  token: string;
  weight: number;
}

export interface RecentTrainedSample {
  text: string;
  label: number;
  trap_type: string;
  source: string;
}

export interface UrlMatterMetrics {
  model_version?: string;
  model_revision?: number;
  ml_model_mode: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  total_samples: number;
  unique_samples?: number;
  duplicate_count?: number;
  scam_samples: number;
  safe_samples: number;
  user_trained_samples: number;
  trained_at_utc?: string;
  top_learned_features?: {
    scam_tokens: LearnedFeatureToken[];
    safe_tokens: LearnedFeatureToken[];
  };
  recent_trained_samples?: RecentTrainedSample[];
}

export interface UrlMatterTrainingStatus {
  feedback_received: boolean;
  feedback_saved: boolean;
  model_retrained: boolean;
  model_version_updated: boolean;
  previous_model_version: string;
  model_version: string;
  updated_model_loaded: boolean;
  total_samples: number;
  unique_samples: number;
  duplicate_count: number;
  user_trained_samples: number;
}

export interface ExtractedUrlScore {
  url: string;
  scam_probability: number;
  verdict: 'SCAM_TRAP' | 'SUSPICIOUS' | 'SAFE' | 'UNKNOWN';
  url_classification?: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'UNKNOWN';
  reputation?: string;
  hostname?: string;
  scheme?: string;
  domain_age_days?: number | null;
  lexical_flags?: string[];
}

export interface EvidenceIndicatorItem {
  indicator: string;
  status: 'DETECTED' | 'NOT_DETECTED' | 'UNKNOWN';
  evidence: string;
  explanation: string;
}

export interface NlpAnalysisResult {
  modality: 'NLP & URL';
  inputText: string;
  inputUrl: string;
  semanticSimilarity: number; // 0-100%
  urgencyFearScore: number; // 0-100%
  impersonationScore?: number; // 0-100%
  urlShannonEntropy: number; // bits/char
  domainAgeDays: number | null;
  domainAlert: string;
  lexicalFlags?: string[];
  explanations?: string[];
  engineMode?: string;
  triggerPhrases: string[];
  detectedCategory: string;
  mlVerdict?: 'SCAM_TRAP' | 'SUSPICIOUS' | 'SAFE' | 'UNKNOWN';
  urlClassification?: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'UNKNOWN';
  scamProbability?: number;
  matterProbability?: number;
  detectedTrapType?: string;
  topLearnedSignals?: string[];
  highlightedPhrases?: string[];
  detectedEvidence?: string[];
  evidenceItems?: EvidenceIndicatorItem[];
  generalRiskIndicators?: string[];
  extractedUrlsBreakdown?: ExtractedUrlScore[];
  realityCheck?: string;
  trainablePayload?: string;
  isFallback?: boolean;
  backendError?: string;
  mlMetrics?: UrlMatterMetrics;
  riskScore: number;
  verdict: VerdictLevel;
  summary: string;
  dos: string[];
  donts: string[];
  extractedIndicators: {
    urls: string[];
    upiIds: string[];
    phones: string[];
  };
}

export interface VoiceTranscriptSegment {
  timestamp: string;
  speaker: 'Caller' | 'System Flag';
  text: string;
  flagged?: boolean;
  flaggedPhrases: string[];
  fearSpike: number;
}

export interface CallProgressionStage {
  stage: string;
  status: 'safe' | 'caution' | 'danger' | 'unknown';
  detail: string;
}

export interface TrapCheckQuestion {
  question: string;
  safeReply: string;
  scammerReply: string;
}

export interface CallMlMetrics {
  model_version?: string;
  ml_model_mode: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  total_samples: number;
  fake_samples: number;
  real_samples: number;
  user_trained_samples: number;
  trained_at_utc?: string;
  top_learned_features?: {
    fake_tokens: LearnedFeatureToken[];
    real_tokens: LearnedFeatureToken[];
  };
  recent_trained_samples?: RecentTrainedSample[];
}

export interface VoiceAnalysisResult {
  modality: 'Voice Guard';
  fileName: string;
  audioReceived?: boolean;
  audioFilename?: string | null;
  audioSizeBytes?: number;
  audioDurationSec?: number | null;
  asrStatus?: string;
  transcriptionEngine?: string;
  speechDetected?: boolean;
  apiTranscriptionUsed?: boolean;
  transcriptionNote?: string;
  prosodyStatus?: string;
  detectedLanguage?: string | null;
  durationSec: number;
  speakingRateWpm: number;
  baselineWpm: number;
  urgencyScore?: number; // 0-100%
  impersonationConfidence: number; // 0-100%
  acousticSpoofScore: number; // 0-100%
  claimedAgency: string;
  asrMode?: string;
  prosodyMode?: string;
  transcript?: string;
  callMatter?: string;
  segments: VoiceTranscriptSegment[];
  redFlagKeywords: string[];
  mlVerdict?: 'FAKE_CALL' | 'FAKE_SCAM' | 'SUSPICIOUS' | 'REAL_CALL' | 'NEEDS_CONTEXT' | 'UNABLE_TO_VERIFY';
  mlFakeProbability?: number | null; // 0.0-1.0
  modelConfidence?: number | null;
  ruleRiskScore?: number;
  contextSufficiency?: string;
  calibrationNote?: string;
  callCategory?: string;
  detectedTrapType?: string;
  evidence?: Record<string, { status: 'DETECTED' | 'NOT_DETECTED' | 'UNKNOWN'; evidence: string[]; detail: string }>;
  authenticSignals?: string[];
  callProgression?: CallProgressionStage[];
  whyFake?: string[];
  topLearnedSignals?: string[];
  topSignals?: string[];
  mlModelMode?: string;
  mlMetrics?: CallMlMetrics;
  backendError?: string;
  realityCheck?: string;
  trapCheckQuestions?: TrapCheckQuestion[];
  questionsToAsk?: string[];
  endOfCallActions?: string[];
  explanations?: string[];
  riskScore: number;
  verdict: VerdictLevel;
  summary: string;
  dos: string[];
  donts: string[];
  extractedIndicators: {
    urls: string[];
    upiIds: string[];
    phones: string[];
  };
}

export interface TamperRegion {
  id: string;
  label: string;
  xPct: number;
  yPct: number;
  wPct: number;
  hPct: number;
  anomalyScore: number;
}

export interface QrDecodedItem {
  index?: number;
  status?: 'DETECTED' | 'NOT_DETECTED' | 'UNKNOWN';
  payload: string;
  type: 'upi' | 'url' | 'text';
  payload_type?: 'url' | 'payment_uri' | 'text' | 'unknown';
  scheme?: string | null;
  hostname?: string | null;
  registered_domain?: string | null;
  https_status?: 'HTTPS' | 'INSECURE_HTTP' | 'MISSING_SCHEME' | 'NOT_APPLICABLE';
  redirect_followed?: boolean;
  redirect_status?: string;
  domain_reputation?: string;
  url_classification?: string;
  platform_owner?: string | null;
  risk_flags: string[];
  risk_indicators?: string[];
  verification_limitations?: string[];
}

export interface QrEvidenceAudit {
  qr_detection_status: 'DETECTED' | 'NOT_DETECTED' | 'UNKNOWN';
  qr_count: number;
  decoded_count?: number;
  total_detected_count?: number;
  undecodable_count: number;
  items: QrDecodedItem[];
  verification_note: string;
}

export interface UrlAnalysisEvidenceItem {
  exact_url: string;
  hostname: string | null;
  registered_domain: string | null;
  domain_category?: string;
  platform_owner?: string | null;
  https_status: string;
  suspicious_hostname_patterns: string[];
  brand_impersonation_indicators: string[];
  shortener_or_redirect_indicators: string[];
  redirect_followed: boolean;
  redirect_status: string;
  threat_intel_result: string;
  ownership_reputation_verified: boolean;
  url_classification: string;
  risk_score: number;
  verification_note: string;
}

export interface OcrTextIndicatorItem {
  indicator: string;
  status: 'DETECTED' | 'NOT_DETECTED' | 'UNKNOWN';
  evidence: string;
  explanation: string;
}

export interface OcrEvidenceAudit {
  ocr_status: 'SUCCESS' | 'TIMEOUT' | 'FAILED';
  text_analysis_complete: boolean;
  extracted_text: string;
  ocr_note: string;
  suspicious_phrases: string[];
  safety_disclaimers: string[];
  text_indicators: OcrTextIndicatorItem[];
}

export interface ImageForensicsEvidence {
  image_integrity_status: string;
  sha256_hash: string;
  visual_signature: string;
  dimensions: { width: number; height: number } | null;
  ela_status: string;
  ela_anomaly_score: number | null;
  tampering_probability: number | null;
  ela_hotspot_count: number;
  manipulation_indicators: string[];
  qr_visual_detection: string;
  forensic_note: string;
}

export interface VisualVerdictExplanation {
  final_verdict: VerdictLevel;
  risk_score: number;
  confidence: number;
  top_evidence: string[];
  missing_information: string[];
  why_selected: string;
  recommended_actions: {
    dos: string[];
    donts: string[];
  };
}

export interface VisualMlClassification {
  ml_verdict:
    | 'SCAM_TRAP'
    | 'SUSPICIOUS'
    | 'SAFE'
    | 'UNKNOWN'
    | 'LOW_CONFIDENCE';
  scam_probability: number;
  training_sample_similarity: number | null;
  training_sample_label: 'SAFE' | 'SCAM' | null;
  similarity_is_proof: boolean;
  detected_trap_type: string;
  model_version?: string;
  updated_model_used?: boolean;
}

export interface VisualVerificationResult {
  official_source_verified: boolean;
  claim_support_status:
    | 'SUPPORTS'
    | 'CONTRADICTS'
    | 'DOES_NOT_ESTABLISH'
    | 'NOT_APPLICABLE';
  link_alignment:
    | 'VERIFIED_OFFICIAL'
    | 'MISMATCH'
    | 'UNVERIFIED_NO_OFFICIAL_LINK'
    | 'NOT_APPLICABLE';
  url_verification_status: string;
  ocr_status: 'SUCCESS' | 'TIMEOUT' | 'FAILED';
  limitation: string | null;
}

export interface InstitutionalVerificationAudit {
  is_institutional_context: boolean;
  context_types: string[];
  extracted_institutions: string[];
  verified_institutions: string[];
  claim_detected: string;
  ownership_status:
    | 'OFFICIAL_COLLEGE_DOMAIN'
    | 'THIRD_PARTY_REGISTRATION_PLATFORM'
    | 'UNVERIFIED_OR_UNKNOWN'
    | 'IMPERSONATION_MISMATCH'
    | 'NOT_APPLICABLE';
  verification_source: string;
  source_freshness?: string | null;
  claim_support_status:
    | 'SUPPORTS'
    | 'CONTRADICTS'
    | 'DOES_NOT_ESTABLISH'
    | 'NOT_APPLICABLE';
  evidence: string[];
  limitations: string[];
}

export interface CompanyVerificationCheck {
  matched: boolean;
  claim_detected?: boolean;
  claim_checked?: string;
  source_document?: string;
  source_freshness?: string | null;
  claim_support_status?:
    | 'SUPPORTS'
    | 'CONTRADICTS'
    | 'DOES_NOT_ESTABLISH'
    | 'NOT_APPLICABLE';
  matched_companies: string[];
  matched_institutions?: string[];
  extracted_institutions?: string[];
  institutional_context_types?: string[];
  official_domains: string[];
  link_alignment:
    | 'VERIFIED_OFFICIAL'
    | 'THIRD_PARTY_REGISTRATION_PLATFORM'
    | 'MISMATCH'
    | 'UNVERIFIED_NO_OFFICIAL_LINK'
    | 'NOT_APPLICABLE';
  matched_scam_rules: string[];
  retrieved_notes: string[];
  check_steps: string[];
  institutional_verification?: InstitutionalVerificationAudit;
}

export interface VisionAnalysisResult {
  modality: 'Visual & QR Shield';
  fileName: string;
  imagePreviewUrl: string | null;
  qrCodes: QrDecodedItem[];
  qrEvidence?: QrEvidenceAudit;
  urlEvidence?: UrlAnalysisEvidenceItem[];
  extractedText: string;
  ocrStatus?: 'SUCCESS' | 'TIMEOUT' | 'FAILED';
  ocrNote: string;
  ocrEvidence?: OcrEvidenceAudit;
  imageForensics?: ImageForensicsEvidence;
  evidenceItems?: OcrTextIndicatorItem[];
  verdictExplanation?: VisualVerdictExplanation;
  mlClassification?: VisualMlClassification;
  verificationResult?: VisualVerificationResult;
  reasons: string[];
  companyCheck?: CompanyVerificationCheck;
  institutionalVerification?: InstitutionalVerificationAudit;
  visualSignature?: string;
  upiVpa: string;
  mlVerdict?:
    | 'SCAM_TRAP'
    | 'SUSPICIOUS'
    | 'SAFE'
    | 'LOW_CONFIDENCE'
    | 'UNABLE_TO_VERIFY';
  confidence?: number; // 0.0-1.0
  scamProbability?: number; // 0.0-1.0
  detectedTrapType?: string;
  topLearnedSignals?: string[];
  trainablePayload?: string;
  mlMetrics?: UrlMatterMetrics;
  backendError?: string;
  riskScore: number;
  verdict: VerdictLevel;
  summary: string;
  dos: string[];
  donts: string[];
  extractedIndicators: {
    urls: string[];
    upiIds: string[];
    phones: string[];
  };
}

export type UnifiedScanResult =
  | NlpAnalysisResult
  | VoiceAnalysisResult
  | VisionAnalysisResult;

export interface EvidenceRecord {
  id: string;
  timestampUtc: string;
  threatCategory: string;
  sourceModality: 'NLP & URL' | 'Voice Guard' | 'Visual & QR Shield' | 'Live Co-Pilot';
  riskScore: number;
  verdict: VerdictLevel;
  sha256Hash: string;
  summary: string;
  scammerArtifacts: {
    urls: string[];
    upiIds: string[];
    phones: string[];
  };
  timeline: string[];
  reportedTo1930: boolean;
}

export interface TrustedContact {
  id: string;
  name: string;
  relation: string;
  phone: string;
  email: string;
  notifyOnCritical: boolean;
  lastAlertedAt?: string;
}

export interface BilingualInstruction {
  titleEn: string;
  titleTe: string;
  urgencyBadge: 'CRITICAL INTERVENTION' | 'HIGH ALERT' | 'GUIDANCE';
  realityCheckEn?: string;
  realityCheckTe?: string;
  questionsToAskEn?: string[];
  questionsToAskTe?: string[];
  stepsEn: string[];
  stepsTe: string[];
  endOfCallActionsEn?: string[];
  endOfCallActionsTe?: string[];
  neverDoEn: string[];
  neverDoTe: string[];
  legalNoteEn: string;
  legalNoteTe: string;
}

export interface CopilotMessage {
  id: string;
  sender: 'user' | 'assistant';
  timestamp: string;
  text: string;
  instruction?: BilingualInstruction;
  detectedRisk?: VerdictLevel;
  mlVerdict?: 'FAKE_CALL' | 'FAKE_SCAM' | 'SUSPICIOUS' | 'REAL_CALL' | 'NEEDS_CONTEXT' | 'UNABLE_TO_VERIFY';
  mlFakeProbability?: number | null;
  topSignals?: string[];
}

export type IncidentScamType =
  | 'upi_bank_fraud'
  | 'fake_job_internship'
  | 'phishing_account_compromise'
  | 'impersonation_extortion'
  | 'qr_payment_scam';

export interface IncidentInvestigatePayload {
  scam_type: IncidentScamType;
  incident_datetime: string;
  amount_inr?: string | number | null;
  suspect_identifiers: string;
  victim_name?: string;
  bank_or_platform?: string;
  summary: string;
  evidence_hashes?: IncidentEvidenceHashItem[];
  completed_actions?: string[];
}

export interface IncidentTimelineStep {
  step: number;
  time_label: string;
  title: string;
  detail: string;
}

export interface IncidentChecklistItem {
  id: string;
  priority: 'IMMEDIATE' | 'HIGH' | 'MEDIUM' | string;
  category: string;
  title: string;
  action: string;
}

export interface IncidentFollowUpDemand {
  demand_datetime: string;
  additional_amount_inr: number | null;
  demand_note: string;
  extracted_indicators: {
    urls: string[];
    upi_ids: string[];
    phones: string[];
    emails: string[];
    utrs: string[];
    handles: string[];
  };
}

export interface IncidentInvestigationResult {
  case_id: string;
  scam_type: IncidentScamType;
  scam_type_label: string;
  incident_datetime: string;
  victim_name?: string;
  amount_inr: number | null;
  bank_or_platform: string;
  summary?: string;
  urgency_level: 'CRITICAL' | 'HIGH' | 'ELEVATED' | string;
  urgency_note: string;
  indicators: {
    urls: string[];
    upi_ids: string[];
    phones: string[];
    emails: string[];
    utrs: string[];
    handles: string[];
  };
  timeline: IncidentTimelineStep[];
  checklist: IncidentChecklistItem[];
  complaint_draft: string;
  follow_up_demands?: IncidentFollowUpDemand[];
  backendError?: string;
}

export interface PendingCaseUpdateProposal {
  requires_confirmation: boolean;
  target_case_id?: string | null;
  additional_amount_inr?: number | null;
  demand_datetime: string;
  demand_note: string;
  additional_identifiers_text: string;
  extracted_indicators: {
    urls: string[];
    upi_ids: string[];
    phones: string[];
    emails: string[];
    utrs: string[];
    handles: string[];
  };
  proposed_timeline_entry: {
    stage?: string;
    time_label: string;
    title: string;
    detail: string;
  };
}

export interface AppendIncidentDemandPayload {
  existing_case: IncidentInvestigationResult;
  additional_amount_inr?: number | string | null;
  demand_datetime: string;
  demand_note: string;
  additional_identifiers?: string;
  victim_name?: string;
  summary_override?: string;
  evidence_hashes?: IncidentEvidenceHashItem[];
  completed_actions?: string[];
  confirmed: boolean;
}

export interface IncidentEvidenceHashItem {
  sha256: string;
  file_name: string;
  size_bytes: number;
  media_type: string;
  recorded_at_utc: string;
}

export interface RecoveryCompanionSource {
  id: string;
  title: string;
  organization: string;
  url: string;
  source_type: 'VERIFIED_OFFICIAL_SOURCE' | 'GENERAL_GUIDANCE' | string;
  last_verified: string;
  relevance_score?: number;
  excerpt?: string;
}

export interface RecoveryCompanionResponse {
  answer: string;
  urgency_priority: 'IMMEDIATE' | 'HIGH' | 'GUIDANCE' | string;
  action_steps: string[];
  context_used: {
    has_active_case: boolean;
    case_id?: string | null;
    scam_type?: string | null;
    scam_type_label?: string | null;
    completed_steps_count: number;
    pending_steps_count: number;
    completed_steps: Array<{ id: string; title: string }>;
    pending_steps: Array<{ id: string; title: string }>;
  };
  verified_sources: RecoveryCompanionSource[];
  general_guidance_notes: string[];
  information_unavailable: boolean;
  missing_case_info: string[];
  suggested_questions: string[];
  suggested_completed_ids: string[];
  pending_case_update?: PendingCaseUpdateProposal | null;
  case_update_declined?: boolean;
  safety_notice: string;
}

export interface RecoveryCompanionChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  timestamp: string;
  response?: RecoveryCompanionResponse;
  error?: string;
  caseUpdateDecision?: 'pending' | 'confirmed' | 'declined';
}
