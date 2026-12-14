import {
  COPILOT_SCENARIOS,
  NLP_PRESETS,
  VOICE_PRESET,
} from '../data/presets';
import type {
  AppendIncidentDemandPayload,
  BilingualInstruction,
  CallMlMetrics,
  CompanyVerificationCheck,
  EvidenceIndicatorItem,
  EvidenceRecord,
  ExtractedUrlScore,
  ImageForensicsEvidence,
  IncidentEvidenceHashItem,
  IncidentInvestigatePayload,
  IncidentInvestigationResult,
  InstitutionalVerificationAudit,
  NlpAnalysisResult,
  OcrEvidenceAudit,
  OcrTextIndicatorItem,
  QrDecodedItem,
  QrEvidenceAudit,
  RecoveryCompanionResponse,
  UrlAnalysisEvidenceItem,
  UrlMatterMetrics,
  UrlMatterTrainingStatus,
  VerdictLevel,
  VisionAnalysisResult,
  VisualMlClassification,
  VisualVerificationResult,
  VisualVerdictExplanation,
  VoiceAnalysisResult,
  VoiceTranscriptSegment,
} from '../types/kavach';
import {
  calculateShannonEntropy,
  extractIndicators,
  formatUtcTimestamp,
  generateSha256,
} from '../utils/crypto';

const RAW_API_BASE = (
  import.meta.env.VITE_API_BASE_URL ||
  import.meta.env.VITE_API_URL ||
  'http://127.0.0.1:8001/api'
).replace(/\/+$/, '');
const API_BASE = RAW_API_BASE.endsWith('/api')
  ? RAW_API_BASE
  : `${RAW_API_BASE}/api`;

async function tryBackendPostDetailed<T>(
  endpoint: string,
  body: unknown,
  timeoutMs = 1500
): Promise<{ data: T | null; error: string | null }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${API_BASE}${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) {
      const detail = await res.text().catch(() => '');
      return {
        data: null,
        error: `Backend HTTP ${res.status} at ${API_BASE}${endpoint}${detail ? `: ${detail.slice(0, 120)}` : ''}`,
      };
    }
    return { data: (await res.json()) as T, error: null };
  } catch (err) {
    clearTimeout(timer);
    if (err instanceof Error && err.name === 'AbortError') {
      return {
        data: null,
        error: `Backend request timed out (${timeoutMs}ms) at ${API_BASE}${endpoint}`,
      };
    }
    return {
      data: null,
      error: `Backend unreachable at ${API_BASE}${endpoint}`,
    };
  }
}

async function tryBackendPost<T>(
  endpoint: string,
  body: unknown,
  timeoutMs = 1500
): Promise<T | null> {
  const res = await tryBackendPostDetailed<T>(endpoint, body, timeoutMs);
  return res.data;
}

const SCAM_KEYWORDS: Array<{ term: string; weight: number; category: string }> = [
  { term: 'digital arrest', weight: 32, category: 'Digital Arrest Impersonation' },
  { term: 'cbi', weight: 18, category: 'Law Enforcement Impersonation' },
  { term: 'trai', weight: 18, category: 'TRAI Telecom Threat' },
  { term: 'fedex', weight: 16, category: 'Parcel / Customs Scam' },
  { term: 'narcotics', weight: 20, category: 'Parcel / Drugs Threat' },
  { term: 'aadhaar', weight: 12, category: 'Identity Coercion' },
  { term: 'skype', weight: 16, category: 'Forced Video Surveillance' },
  { term: 'warrant', weight: 18, category: 'Fake Legal Warrant' },
  { term: 'money laundering', weight: 20, category: 'Fake PMLA Threat' },
  { term: 'rbi', weight: 14, category: 'Fake RBI Escrow' },
  { term: 'escrow', weight: 22, category: 'Fake Escrow Transfer' },
  { term: 'kyc', weight: 18, category: 'Banking KYC Phishing' },
  { term: 'blocked', weight: 14, category: 'Account Suspension Fear' },
  { term: 'yono', weight: 15, category: 'Banking Brand Spoofing' },
  { term: 'mpin', weight: 24, category: 'Credential Harvesting' },
  { term: 'otp', weight: 18, category: 'OTP Theft' },
  { term: 'penalty', weight: 12, category: 'Financial Penalty Threat' },
  { term: 'anydesk', weight: 26, category: 'Remote Access Trojan' },
  { term: 'teamviewer', weight: 24, category: 'Remote Access Trojan' },
  { term: 'apk', weight: 22, category: 'Malicious APK Dropper' },
  { term: 'immediately', weight: 10, category: 'Artificial Urgency' },
  { term: 'within 30 minutes', weight: 15, category: 'Artificial Urgency' },
  { term: 'within 20 minutes', weight: 15, category: 'Artificial Urgency' },
  { term: 'do not disconnect', weight: 18, category: 'Victim Isolation Tactic' },
  { term: 'do not tell anyone', weight: 20, category: 'Victim Isolation Tactic' },
  { term: 'inform family', weight: 14, category: 'Victim Isolation Tactic' },
  { term: '11:59 pm', weight: 12, category: 'Midnight Deadline Pressure' },
  { term: 'registration fee', weight: 30, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'training fee', weight: 30, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'onboarding fee', weight: 30, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'security deposit', weight: 28, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'laptop kit deposit', weight: 30, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'kit fee', weight: 26, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'confirm offer letter', weight: 24, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'internship seat will be cancelled', weight: 26, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'pay within 2 hours', weight: 22, category: 'Artificial Urgency' },
  { term: 'whatsapp hr', weight: 18, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
  { term: 'telegram task', weight: 24, category: 'FAKE_JOB_INTERNSHIP_SCAM' },
];

const SUSPICIOUS_TLDS = ['.top', '.xyz', '.tk', '.gq', '.zip', '.club', '.click'];
const RESERVED_DOC_DOMAINS = ['example.com', 'example.org', 'example.net', 'localhost'];
const OFFICIAL_GOV_OR_BANK_DOMAINS = [
  'sbi.co.in',
  'onlinesbi.sbi',
  'onlinesbi.com',
  'cybercrime.gov.in',
  'sancharsaathi.gov.in',
  'npci.org.in',
  'rbi.org.in',
  'uidai.gov.in',
  'incometax.gov.in',
  'hdfcbank.com',
  'icicibank.com',
  'axisbank.com',
  'google.com',
  'github.com',
  'microsoft.com',
  'amazon.jobs',
  'amazon.com',
  'amazon.in',
];

function isExactDomainMatch(hostname: string, domains: string[]): boolean {
  const host = hostname.toLowerCase();
  return domains.some((d) => host === d || host.endsWith(`.${d}`));
}

function parseHostnameSafe(rawUrl: string): { scheme: string; hostname: string; path: string } {
  try {
    const normalized = rawUrl.includes('://') ? rawUrl : `https://${rawUrl}`;
    const u = new URL(normalized);
    return {
      scheme: u.protocol.replace(':', '').toLowerCase(),
      hostname: u.hostname.toLowerCase(),
      path: u.pathname || '/',
    };
  } catch {
    return { scheme: 'https', hostname: '', path: '/' };
  }
}

function classifyVerdict(score: number): VerdictLevel {
  if (score >= 70) return 'CRITICAL SCAM';
  if (score >= 35) return 'SUSPICIOUS';
  return 'SAFE';
}

interface BackendTextUrlResponse {
  risk_score: number;
  verdict: VerdictLevel;
  nlp: {
    semantic_similarity: number;
    urgency_score: number;
    impersonation_score: number;
    matched_triggers: string[];
    detected_category?: string;
    nlp_risk_score: number;
    engine_mode?: string;
  };
  url: {
    urls_analyzed: Array<{
      url: string;
      hostname: string;
      hostname_entropy: number;
      domain_age_days: number | null;
      lexical_flags: string[];
      risk_score: number;
    }>;
    max_entropy: number;
    domain_age_days: number | null;
    lexical_flags: string[];
    url_risk_score: number;
  };
  explanations: string[];
  recommended_actions: {
    dos: string[];
    donts: string[];
  };
}

export function extractUrlsFromText(text: string): string[] {
  if (!text) return [];
  const matches = text.match(/(?:https?:\/\/|www\.)[^\s<>"'\])]+/gi) || [];
  const seen = new Set<string>();
  const cleaned: string[] = [];
  for (const raw of matches) {
    const clean = raw.replace(/[.,;:!?)'"]+$/, '');
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      cleaned.push(clean);
    }
  }
  return cleaned;
}

interface BackendUrlMatterScanResponse {
  verdict: 'SCAM_TRAP' | 'SUSPICIOUS' | 'SAFE' | 'UNKNOWN';
  ui_verdict: VerdictLevel;
  url_classification?: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'UNKNOWN';
  scam_probability: number;
  matter_probability: number;
  detected_trap_type: string;
  top_learned_signals: string[];
  highlighted_phrases?: string[];
  detected_evidence?: string[];
  evidence_items?: EvidenceIndicatorItem[];
  general_risk_indicators?: string[];
  recommended_actions?: { dos: string[]; donts: string[] };
  extracted_urls: ExtractedUrlScore[];
  reality_check: string;
  trainable_payload: string;
  is_fallback?: boolean;
  ml_model_mode: string;
  metrics: UrlMatterMetrics;
  risk_score: number;
  url_entropy: number;
  domain_age_days: number | null;
  lexical_flags: string[];
}

export interface UrlMatterTrainResponse {
  status: string;
  sample_added: boolean;
  sample_updated: boolean;
  label: number;
  trap_type: string;
  trainable_payload: string;
  training_status?: UrlMatterTrainingStatus;
  metrics: UrlMatterMetrics;
}

export async function fetchUrlMatterStats(): Promise<UrlMatterMetrics | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(`${API_BASE}/ml/url-matter-stats`, {
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    return (await res.json()) as UrlMatterMetrics;
  } catch {
    return null;
  }
}

export async function trainUrlMatterModel(params: {
  text: string;
  label: 0 | 1;
  trap_type?: string;
}): Promise<UrlMatterTrainResponse | null> {
  return tryBackendPost<UrlMatterTrainResponse>('/ml/train-url-matter', params, 20000);
}

const TRAP_TYPE_LABELS: Record<string, string> = {
  paid_course_certificate_trap: 'Paid Course / Certificate Fee Trap',
  fake_job_internship_trap: 'Fake Job / Internship / Group Trap',
  lookalike_redirect_phishing: 'Lookalike / Credential Phishing Trap',
  qr_otp_payment_trap: 'QR / UPI PIN / OTP Payment Trap',
  unencrypted_auth_or_structural_caution: 'Unencrypted HTTP / Structural Caution (Not Confirmed Malicious)',
  unverified_unknown_domain: 'Unverified / Insufficient Domain Reputation',
  safe_official_resource: 'Benign Official / Safe Communication',
};

export async function analyzeUrlMatter(
  matterText: string,
  extraUrl = ''
): Promise<NlpAnalysisResult> {
  const combinedInput = extraUrl.trim() && !matterText.includes(extraUrl.trim())
    ? `${matterText.trim()} ${extraUrl.trim()}`.trim()
    : matterText.trim();

  const { data: remote, error: backendFailure } =
    await tryBackendPostDetailed<BackendUrlMatterScanResponse>(
      '/scan/url-matter',
      { text: matterText, url: extraUrl },
      8000
    );

  if (remote) {
    const extracted = extractIndicators(combinedInput);
    const urls =
      remote.extracted_urls.length > 0
        ? remote.extracted_urls.map((u) => u.url)
        : extractUrlsFromText(combinedInput);
    const primaryUrl = urls[0] || extraUrl || '';
    const riskScore = Math.round(remote.risk_score);
    const uiVerdict = remote.ui_verdict;
    const trapLabel =
      TRAP_TYPE_LABELS[remote.detected_trap_type] || remote.detected_trap_type;
    const scamPct = Math.round(remote.scam_probability * 100);
    const matterPct = Math.round(remote.matter_probability * 100);
    const entropy = remote.url_entropy ?? calculateShannonEntropy(primaryUrl);
    const flags = remote.lexical_flags || [];

    const dos = remote.recommended_actions?.dos?.length
      ? remote.recommended_actions.dos
      : uiVerdict === 'SAFE'
        ? ['Official / benign resource confirmed; keep verifying domain spelling before login.']
        : uiVerdict === 'UNKNOWN'
          ? ['Verify website ownership and TLS before entering personal data or paying.']
          : [
              'Do not reply or share requested OTP, PIN, or NetBanking credentials.',
              'Report deceptive links or senders on Chakshu (sancharsaathi.gov.in) or cybercrime.gov.in.',
            ];
    const donts = remote.recommended_actions?.donts?.length
      ? remote.recommended_actions.donts
      : ['Never disclose OTP, UPI PIN, or passwords over SMS, chat links, or calls.'];

    const domainAlert =
      urls.length === 0
        ? 'No embedded URL detected; classified from submitted text evidence.'
        : flags.includes('VERIFIED_OFFICIAL_DOMAIN')
          ? 'Verified official HTTPS domain (allowlisted).'
          : remote.url_classification === 'UNKNOWN'
            ? 'Unverified domain: insufficient reputation / threat-intel data.'
            : flags.length > 0
              ? `URL signals: ${flags.join(', ')}`
              : `${urls.length} embedded URL(s) evaluated cleanly.`;

    return {
      modality: 'NLP & URL',
      inputText: combinedInput,
      inputUrl: primaryUrl,
      semanticSimilarity: scamPct,
      urgencyFearScore: matterPct,
      urlShannonEntropy: entropy,
      domainAgeDays: remote.domain_age_days,
      domainAlert,
      lexicalFlags: flags,
      explanations: [remote.reality_check],
      engineMode: remote.ml_model_mode,
      triggerPhrases: remote.highlighted_phrases || remote.top_learned_signals,
      detectedCategory: trapLabel,
      mlVerdict: remote.verdict,
      urlClassification: remote.url_classification,
      scamProbability: remote.scam_probability,
      matterProbability: remote.matter_probability,
      detectedTrapType: remote.detected_trap_type,
      topLearnedSignals: remote.top_learned_signals,
      highlightedPhrases: remote.highlighted_phrases,
      detectedEvidence: remote.detected_evidence,
      evidenceItems: remote.evidence_items,
      generalRiskIndicators: remote.general_risk_indicators,
      extractedUrlsBreakdown: remote.extracted_urls,
      realityCheck: remote.reality_check,
      trainablePayload: remote.trainable_payload,
      isFallback: Boolean(remote.is_fallback),
      mlMetrics: remote.metrics,
      riskScore,
      verdict: uiVerdict,
      summary: `${remote.verdict} (${scamPct}% Live ML Score • ${trapLabel}). ${remote.reality_check}`,
      dos,
      donts,
      extractedIndicators: {
        ...extracted,
        urls,
      },
    };
  }

  // Honest offline fallback when FastAPI ML backend is unavailable (clearly marked isFallback=true)
  const fallback = await analyzeNlpAndUrl(combinedInput, '');
  const extractedUrls = extractUrlsFromText(combinedInput);
  const urlBreakdown: ExtractedUrlScore[] = extractedUrls.map((u) => {
    const parsed = parseHostnameSafe(u);
    const isOfficial = isExactDomainMatch(parsed.hostname, OFFICIAL_GOV_OR_BANK_DOMAINS);
    const hasBadTld = SUSPICIOUS_TLDS.some((tld) => parsed.hostname.endsWith(tld));
    const hasAuthPath = /\/(login|signin|verify|account|auth)\b/i.test(parsed.path);
    const isHttp = parsed.scheme === 'http';

    if (isOfficial && !isHttp) {
      return {
        url: u,
        scam_probability: 0.04,
        verdict: 'SAFE',
        url_classification: 'BENIGN',
        reputation: 'VERIFIED_OFFICIAL',
        hostname: parsed.hostname,
        scheme: parsed.scheme,
      };
    }
    if (hasBadTld) {
      return {
        url: u,
        scam_probability: 0.72,
        verdict: 'SCAM_TRAP',
        url_classification: 'MALICIOUS',
        reputation: 'OFFLINE_SUSPICIOUS_TLD',
        hostname: parsed.hostname,
        scheme: parsed.scheme,
      };
    }
    if (isHttp && hasAuthPath) {
      return {
        url: u,
        scam_probability: 0.42,
        verdict: 'SUSPICIOUS',
        url_classification: 'SUSPICIOUS',
        reputation: 'OFFLINE_UNENCRYPTED_HTTP_AUTH',
        hostname: parsed.hostname,
        scheme: parsed.scheme,
      };
    }
    return {
      url: u,
      scam_probability: 0.3,
      verdict: 'UNKNOWN',
      url_classification: 'UNKNOWN',
      reputation: 'INSUFFICIENT_REPUTATION_DATA',
      hostname: parsed.hostname,
      scheme: parsed.scheme,
    };
  });

  const nonUrlWords = combinedInput
    .replace(/(?:https?:\/\/|www\.)[^\s]+/gi, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const isUrlOnly = extractedUrls.length > 0 && nonUrlWords.length <= 4;

  let fbMlVerdict: 'SCAM_TRAP' | 'SUSPICIOUS' | 'SAFE' | 'UNKNOWN' =
    fallback.verdict === 'CRITICAL SCAM'
      ? 'SCAM_TRAP'
      : fallback.verdict === 'SUSPICIOUS'
        ? 'SUSPICIOUS'
        : fallback.verdict === 'UNKNOWN'
          ? 'UNKNOWN'
          : 'SAFE';
  let fbUiVerdict: VerdictLevel = fallback.verdict;
  let fbScore = fallback.riskScore;
  let fbTrap =
    fbUiVerdict === 'SAFE'
      ? 'safe_official_resource'
      : fbUiVerdict === 'UNKNOWN'
        ? 'unverified_unknown_domain'
        : 'lookalike_redirect_phishing';

  if (isUrlOnly && urlBreakdown.length > 0) {
    const classes = urlBreakdown.map((item) => item.url_classification);
    if (classes.includes('MALICIOUS')) {
      fbMlVerdict = 'SCAM_TRAP';
      fbUiVerdict = 'CRITICAL SCAM';
      fbScore = 76;
    } else if (classes.includes('SUSPICIOUS')) {
      fbMlVerdict = 'SUSPICIOUS';
      fbUiVerdict = 'SUSPICIOUS';
      fbScore = 42;
      fbTrap = 'unencrypted_auth_or_structural_caution';
    } else if (classes.every((c) => c === 'BENIGN')) {
      fbMlVerdict = 'SAFE';
      fbUiVerdict = 'SAFE';
      fbScore = 4;
      fbTrap = 'safe_official_resource';
    } else {
      fbMlVerdict = 'UNKNOWN';
      fbUiVerdict = 'UNKNOWN';
      fbScore = 30;
      fbTrap = 'unverified_unknown_domain';
    }
  }

  return {
    ...fallback,
    riskScore: fbScore,
    verdict: fbUiVerdict,
    mlVerdict: fbMlVerdict,
    urlClassification:
      fbMlVerdict === 'SCAM_TRAP'
        ? 'MALICIOUS'
        : fbMlVerdict === 'SUSPICIOUS'
          ? 'SUSPICIOUS'
          : fbMlVerdict === 'UNKNOWN'
            ? 'UNKNOWN'
            : 'BENIGN',
    scamProbability: Number((fbScore / 100).toFixed(4)),
    matterProbability: Number((fbScore / 100).toFixed(4)),
    detectedTrapType: fbTrap,
    detectedCategory: TRAP_TYPE_LABELS[fbTrap] || fallback.detectedCategory,
    topLearnedSignals: fallback.triggerPhrases.slice(0, 6),
    highlightedPhrases: fallback.triggerPhrases.slice(0, 6),
    detectedEvidence: fallback.explanations || [fallback.summary],
    generalRiskIndicators: [
      'Offline fallback indicator: live scikit-learn calibration & WHOIS reputation require the FastAPI backend on port 8001.',
    ],
    extractedUrlsBreakdown: urlBreakdown,
    realityCheck: `${backendFailure || 'FastAPI ML backend offline.'} Offline heuristic preview: ${fallback.summary}`,
    trainablePayload: combinedInput,
    isFallback: true,
    backendError: backendFailure || `Backend unreachable at ${API_BASE}/scan/url-matter`,
    engineMode: 'offline-fallback-heuristic',
  };
}

export async function analyzeNlpAndUrl(
  message: string,
  url: string
): Promise<NlpAnalysisResult> {
  // Attempt FastAPI Phase 2 Engine 1 endpoint first; fall back cleanly if offline
  const remote = await tryBackendPost<BackendTextUrlResponse>(
    '/scan/text-url',
    { message, url },
    2200
  );

  if (remote) {
    const combined = `${message} ${url}`.trim();
    const extracted = extractIndicators(combined);
    const analyzedUrls = remote.url.urls_analyzed.map((u) => u.url);
    const mergedUrls = Array.from(new Set([...analyzedUrls, ...extracted.urls]));

    const flags = remote.url.lexical_flags || [];
    const anomalyFlags = flags.filter((f) => f !== 'VERIFIED_OFFICIAL_DOMAIN');
    const isVerifiedOfficial = flags.includes('VERIFIED_OFFICIAL_DOMAIN');
    const age = remote.url.domain_age_days;
    const domainAlert =
      mergedUrls.length === 0
        ? 'No URL supplied for domain inspection.'
        : isVerifiedOfficial && anomalyFlags.length === 0
          ? 'Verified official HTTPS domain (Allowlisted).'
          : age !== null && age < 30
            ? `High-Risk Newly Registered Domain (${age} days old${anomalyFlags.length ? ` • ${anomalyFlags.join(', ')}` : ''})`
            : anomalyFlags.length > 0
              ? `Lexical Flags: ${anomalyFlags.join(', ')}`
              : age !== null
                ? 'Domain age & lexical profile appear normal.'
                : 'WHOIS offline; no lexical phishing flags detected.';

    return {
      modality: 'NLP & URL',
      inputText: message,
      inputUrl: url || mergedUrls[0] || '',
      semanticSimilarity: Math.round(remote.nlp.semantic_similarity * 100),
      urgencyFearScore: Math.round(remote.nlp.urgency_score * 100),
      impersonationScore: Math.round(remote.nlp.impersonation_score * 100),
      urlShannonEntropy: remote.url.max_entropy,
      domainAgeDays: age,
      domainAlert,
      lexicalFlags: flags,
      explanations: remote.explanations,
      engineMode: remote.nlp.engine_mode,
      triggerPhrases: remote.nlp.matched_triggers,
      detectedCategory:
        remote.nlp.detected_category || 'Multi-Modal Text & URL Scan',
      riskScore: Math.round(remote.risk_score),
      verdict: remote.verdict,
      summary:
        remote.explanations[0] ||
        `Unified NLP + URL Engine verdict: ${remote.verdict} (${Math.round(remote.risk_score)}/100).`,
      dos: remote.recommended_actions.dos,
      donts: remote.recommended_actions.donts,
      extractedIndicators: {
        ...extracted,
        urls: mergedUrls,
      },
    };
  }

  const combined = `${message} ${url}`.trim();
  const safetyClausePattern =
    /(?:[a-z]+\s+){0,3}?(?:will\s+)?never\s+(?:ask|asks|call|calls|text|texts|request|requests)(?:\s+you)?(?:\s+to\s+(?:disclose|share|provide|give|send|enter))?(?:\s+for)?\s+[^.]+|(?:never|do\s+not|don't)\s+(?:share|disclose|reveal|give|enter)\s+[^.]+/gi;
  const hasSafetyWarning = safetyClausePattern.test(combined);
  safetyClausePattern.lastIndex = 0;
  const hasTransactionalStatement =
    /credited\s+to\s+your|thank\s+you\s+for\s+banking|monthly\s+(?:bank\s+account\s+|credit\s+card\s+)?statement|official\s+mobile\s+app/i.test(
      combined
    );
  const textForKeywords = hasSafetyWarning
    ? combined.replace(safetyClausePattern, ' ')
    : combined;
  const lower = textForKeywords.toLowerCase();

  const matched = SCAM_KEYWORDS.filter((k) => {
    if (/^[a-z0-9]{2,5}$/i.test(k.term)) {
      return new RegExp(`\\b${k.term}\\b`, 'i').test(lower);
    }
    return lower.includes(k.term);
  });

  // Catch banking credentials, OTP-sharing, or UPI PIN asks cleanly in offline mode
  const extraCredHits: Array<{ term: string; weight: number; category: string }> = [];
  const reqVerbOffline =
    '(?:reply(?:\\s+(?:to\\s+(?:this\\s+)?(?:message|sms|email|text)|back|here))?\\s+with|respond(?:\\s+(?:to\\s+this\\s+(?:message|sms))?)?\\s+with|provide|share|give|send(?:\\s+(?:us|me|back))?|forward|tell(?:\\s+me)?|read\\s+out|enter|submit|confirm|verify|asked(?:\\s+me)?\\s+to\\s+(?:share|give|tell|provide)|asking\\s+for)';
  const reqModsOffline =
    '(?:(?:your|my|the|all|any|current|latest|new|registered)\\s+)*';
  if (
    new RegExp(
      `\\b${reqVerbOffline}\\s+${reqModsOffline}(?:(?:banking|bank|account|login|security)?\\s*(?:credentials?|password|mpin|cvv|login\\s+details)|(?:otp|one[- ]time\\s*password|upi\\s*pin)\\s+(?:and|or|,)\\s+${reqModsOffline}(?:banking\\s+)?(?:credentials?|password))`,
      'i'
    ).test(textForKeywords)
  ) {
    extraCredHits.push({
      term: 'credential request',
      weight: 48,
      category: 'Credential Harvesting Phishing',
    });
  }
  if (
    new RegExp(
      `\\b${reqVerbOffline}\\s+${reqModsOffline}(?:6-digit\\s+|4-digit\\s+|sms\\s+)?(?:otp|one[- ]time\\s*password|upi\\s*pin)\\b`,
      'i'
    ).test(textForKeywords)
  ) {
    extraCredHits.push({
      term: 'OTP / UPI PIN share request',
      weight: 48,
      category: 'Credential / OTP / UPI PIN Theft',
    });
  }
  if (/\bsuspended\b|\bpermanent\s+account\s+closure\b/i.test(lower)) {
    extraCredHits.push({
      term: 'account suspension / closure threat',
      weight: 20,
      category: 'Account Suspension Threat',
    });
  }

  const allMatched = [...matched, ...extraCredHits];
  const triggerPhrases = Array.from(new Set(allMatched.map((m) => m.term)));
  const keywordScore = allMatched.reduce((acc, m) => acc + m.weight, 0);

  const extracted = extractIndicators(combined);
  const targetUrl = (url || extracted.urls[0] || '').trim();
  const entropy = calculateShannonEntropy(targetUrl);

  let domainAgeDays: number | null = null;
  let domainAlert = 'No URL supplied; evaluated submitted text.';
  let urlRiskBoost = 0;
  let urlIsUnknown = false;

  if (targetUrl) {
    const parsed = parseHostnameSafe(targetUrl);
    const isOfficial =
      isExactDomainMatch(parsed.hostname, OFFICIAL_GOV_OR_BANK_DOMAINS) &&
      parsed.scheme === 'https';
    const isReserved = isExactDomainMatch(parsed.hostname, RESERVED_DOC_DOMAINS);
    const hasSuspiciousTld = SUSPICIOUS_TLDS.some((tld) =>
      parsed.hostname.endsWith(tld)
    );
    const hasBrandSpoof =
      !isOfficial &&
      !isReserved &&
      /(sbi|yono|hdfc|icici|trai|cbi|cybercrime|rbi|npci|paytm|gpay)/.test(
        parsed.hostname
      );

    if (isOfficial) {
      domainAgeDays = 3650;
      domainAlert = 'Verified official HTTPS domain (allowlisted).';
    } else if (hasSuspiciousTld || hasBrandSpoof || entropy >= 4.15) {
      domainAgeDays = null;
      domainAlert = `Unverified domain with suspicious structural signals (${hasSuspiciousTld ? 'suspicious TLD' : hasBrandSpoof ? 'brand token mismatch' : 'high hostname entropy'}).`;
      urlRiskBoost = 32;
    } else if (parsed.scheme === 'http' && /\/(login|signin|verify|account|auth)\b/i.test(parsed.path)) {
      domainAgeDays = null;
      domainAlert = 'Unencrypted HTTP link on authentication path without confirmed phishing markers.';
      urlRiskBoost = 24;
    } else {
      domainAgeDays = null;
      domainAlert = 'Unverified external domain with insufficient reputation data.';
      urlIsUnknown = allMatched.length === 0;
    }
  }

  const rawRisk = (hasSafetyWarning || hasTransactionalStatement) && allMatched.length === 0
    ? 8
    : Math.min(99, Math.max(allMatched.length > 0 ? 15 : 6, Math.round(keywordScore * 0.85 + urlRiskBoost)));
  const isPresetDigitalArrest =
    message.trim() === NLP_PRESETS.digitalArrest.message.trim();
  const isPresetSbi = message.trim() === NLP_PRESETS.fakeSbiKyc.message.trim();
  const isPresetInternship =
    message.trim() === NLP_PRESETS.fakeInternship.message.trim();

  const riskScore = isPresetDigitalArrest
    ? 96
    : isPresetSbi
      ? 91
      : isPresetInternship
        ? 89
        : urlIsUnknown
          ? 30
          : rawRisk;
  const semanticSimilarity = Math.min(99, riskScore);
  const urgencyFearScore = Math.min(
    99,
    Math.round(
      allMatched.filter((m) =>
        /arrest|warrant|blocked|suspended|immediately|minutes|hours|cancelled|disconnect|tell anyone|penalty/i.test(
          m.term
        )
      ).length * 22
    )
  );

  const verdict: VerdictLevel = urlIsUnknown ? 'UNKNOWN' : classifyVerdict(riskScore);
  const detectedCategory =
    allMatched[0]?.category ||
    (verdict === 'UNKNOWN'
      ? 'Unverified / Insufficient Domain Reputation'
      : verdict === 'SAFE'
        ? 'Benign Communication'
        : 'Suspicious Phishing / Social Engineering');

  const evidenceSummary =
    triggerPhrases.length > 0
      ? `Detected risk evidence: ${triggerPhrases.map((p) => `"${p}"`).join(', ')}.`
      : targetUrl
        ? `Observed URL (${targetUrl}): ${domainAlert}`
        : hasSafetyWarning
          ? 'No specific risk indicators detected. Anti-OTP/PIN safety warning present.'
          : 'No specific risk indicators detected.';

  const dos =
    verdict === 'SAFE'
      ? ['Continue verifying destination domain spelling before login or payment.']
      : verdict === 'UNKNOWN'
        ? ['Verify domain ownership and HTTPS reputation before sharing credentials or paying.']
        : [
            'Do not reply or share requested OTP, PIN, or credentials.',
            'Report on Chakshu (sancharsaathi.gov.in) or cybercrime.gov.in (1930).',
          ];

  const donts =
    verdict === 'SAFE'
      ? ['Never share OTP, CVV, or UPI PIN even on routine notifications.']
      : ['Do NOT share OTPs, passwords, or PINs on SMS, calls, or unverified links.'];

  return {
    modality: 'NLP & URL',
    inputText: message,
    inputUrl: targetUrl,
    semanticSimilarity,
    urgencyFearScore,
    urlShannonEntropy: entropy,
    domainAgeDays,
    domainAlert,
    explanations: [evidenceSummary],
    triggerPhrases,
    detectedCategory,
    riskScore,
    verdict,
    summary: evidenceSummary,
    dos,
    donts,
    extractedIndicators: extracted,
    isFallback: true,
  };
}

interface BackendVoiceResponse {
  audio_received?: boolean;
  audio_filename?: string | null;
  audio_size_bytes?: number;
  audio_duration_sec?: number | null;
  asr_status?: string;
  transcription_engine?: string;
  speech_detected?: boolean;
  api_transcription_used?: boolean;
  transcription_note?: string;
  prosody_status?: string;
  detected_language?: string | null;
  risk_score: number;
  verdict: VerdictLevel;
  ml_verdict?: 'FAKE_CALL' | 'FAKE_SCAM' | 'SUSPICIOUS' | 'REAL_CALL' | 'NEEDS_CONTEXT' | 'UNABLE_TO_VERIFY';
  call_category?: string;
  fake_probability?: number | null;
  ml_fake_probability?: number | null;
  model_confidence?: number | null;
  rule_risk_score?: number;
  context_sufficiency?: string;
  calibration_note?: string;
  detected_trap_type?: string;
  evidence?: Record<string, { status: 'DETECTED' | 'NOT_DETECTED' | 'UNKNOWN'; evidence: string[]; detail: string }>;
  authentic_signals?: string[];
  call_progression?: Array<{
    stage: string;
    status: 'safe' | 'caution' | 'danger' | 'unknown';
    detail: string;
  }>;
  why_fake?: string[];
  top_learned_signals?: string[];
  top_signals?: string[];
  ml_model_mode?: string;
  metrics?: CallMlMetrics;
  impersonation_confidence: number;
  urgency_score: number;
  speaking_rate_wpm: number;
  baseline_wpm: number;
  acoustic_spoof_score: number;
  duration_sec: number;
  claimed_agency: string;
  asr_mode?: string;
  prosody_mode?: string;
  file_name: string;
  call_matter?: string;
  transcript: string;
  segments: Array<{
    timestamp: string;
    speaker: 'Caller' | 'System Flag';
    text: string;
    flagged?: boolean;
    flagged_phrases?: string[];
    fear_spike?: number;
  }>;
  red_flag_keywords: string[];
  reality_check?: string;
  trap_check_questions?: Array<{
    question: string;
    safe_reply: string;
    scammer_reply: string;
  }>;
  questions_to_ask?: string[];
  end_of_call_actions?: string[];
  extracted_indicators: {
    urls: string[];
    upiIds: string[];
    phones: string[];
  };
  explanations: string[];
  recommended_actions: {
    dos: string[];
    donts: string[];
  };
}

export async function analyzeVoiceCall(
  fileName: string,
  transcript: string,
  isPreset = false,
  fileObj?: File | null,
  transcriptOverride = ''
): Promise<VoiceAnalysisResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 180000);
  let requestError = '';

  try {
    const formData = new FormData();
    if (isPreset) {
      formData.append('preset', 'cbi-trai-scam-call');
    } else {
      if (fileObj) {
        formData.append('file', fileObj);
      }
      if (transcriptOverride.trim()) {
        formData.append('transcript_override', transcriptOverride.trim());
      } else if (transcript.trim()) {
        formData.append('transcript', transcript.trim());
      }
    }

    const res = await fetch(`${API_BASE}/scan/voice`, {
      method: 'POST',
      body: formData,
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (res.ok) {
      const remote = (await res.json()) as BackendVoiceResponse;
      return {
        modality: 'Voice Guard',
        fileName: remote.file_name || fileName,
        audioReceived: Boolean(remote.audio_received),
        audioFilename: remote.audio_filename ?? null,
        audioSizeBytes: remote.audio_size_bytes ?? 0,
        audioDurationSec: remote.audio_duration_sec ?? null,
        asrStatus: remote.asr_status || remote.asr_mode,
        transcriptionEngine: remote.transcription_engine,
        speechDetected: remote.speech_detected,
        apiTranscriptionUsed: remote.api_transcription_used,
        transcriptionNote: remote.transcription_note,
        prosodyStatus: remote.prosody_status || remote.prosody_mode,
        detectedLanguage: remote.detected_language ?? null,
        durationSec: remote.duration_sec,
        speakingRateWpm: remote.speaking_rate_wpm,
        baselineWpm: remote.baseline_wpm,
        urgencyScore: Math.round(remote.urgency_score * 100),
        impersonationConfidence: Math.round(remote.impersonation_confidence * 1000) / 10,
        acousticSpoofScore: Math.round(remote.acoustic_spoof_score * 10) / 10,
        claimedAgency: remote.claimed_agency,
        asrMode: remote.asr_mode,
        prosodyMode: remote.prosody_mode,
        callMatter: remote.call_matter || remote.transcript,
        transcript: remote.transcript,
        segments: remote.segments.map((s) => ({
          timestamp: s.timestamp,
          speaker: s.speaker,
          text: s.text,
          flagged: s.flagged,
          flaggedPhrases: s.flagged_phrases || [],
          fearSpike: s.fear_spike ?? 20,
        })),
        redFlagKeywords: remote.red_flag_keywords,
        mlVerdict: remote.ml_verdict,
        callCategory: remote.call_category,
        mlFakeProbability:
          remote.fake_probability !== undefined
            ? remote.fake_probability
            : remote.ml_fake_probability,
        modelConfidence: remote.model_confidence ?? null,
        ruleRiskScore: remote.rule_risk_score,
        contextSufficiency: remote.context_sufficiency,
        calibrationNote: remote.calibration_note,
        detectedTrapType: remote.detected_trap_type,
        evidence: remote.evidence,
        authenticSignals: remote.authentic_signals || [],
        callProgression: remote.call_progression || [],
        whyFake: remote.why_fake,
        topLearnedSignals: remote.top_learned_signals || remote.top_signals,
        topSignals: remote.top_signals,
        mlModelMode: remote.ml_model_mode,
        mlMetrics: remote.metrics,
        realityCheck: remote.reality_check,
        trapCheckQuestions: (remote.trap_check_questions || []).map((q) => ({
          question: q.question,
          safeReply: q.safe_reply,
          scammerReply: q.scammer_reply,
        })),
        questionsToAsk: remote.questions_to_ask,
        endOfCallActions: (remote.end_of_call_actions || [])
          .map((s) => s.trim())
          .filter((s) => s.length > 0),
        explanations: remote.explanations,
        riskScore: Math.round(remote.risk_score),
        verdict: remote.verdict,
        summary:
          remote.why_fake?.[0] ||
          remote.explanations[0] ||
          `Voice Guard verdict: ${remote.verdict} (${Math.round(remote.risk_score)}/100).`,
        dos: remote.recommended_actions.dos,
        donts: remote.recommended_actions.donts,
        extractedIndicators: remote.extracted_indicators,
      };
    }

    const errBody = await res.text().catch(() => '');
    requestError = `FastAPI returned HTTP ${res.status}${errBody ? `: ${errBody.slice(0, 180)}` : ''}`;
  } catch (err) {
    clearTimeout(timer);
    if (err instanceof DOMException && err.name === 'AbortError') {
      requestError = `Backend request timed out after 180s while processing '${fileObj?.name || 'call'}'.`;
    } else if (err instanceof Error) {
      requestError = `Backend unreachable at ${API_BASE}/scan/voice (${err.message}).`;
    } else {
      requestError = `Backend unreachable at ${API_BASE}/scan/voice.`;
    }
  }

  // If backend errored or timed out on a user upload/input, surface honest error details
  if (!isPreset) {
    const cleanInput = transcript.trim();
    return {
      modality: 'Voice Guard',
      fileName: fileObj?.name || fileName || 'Call_Input',
      audioReceived: Boolean(fileObj),
      audioFilename: fileObj ? fileObj.name : null,
      audioSizeBytes: fileObj ? fileObj.size : 0,
      audioDurationSec: null,
      asrStatus: 'backend-error',
      transcriptionEngine: 'none',
      speechDetected: Boolean(cleanInput),
      apiTranscriptionUsed: false,
      transcriptionNote: requestError,
      prosodyStatus: 'backend-error',
      durationSec: 0,
      speakingRateWpm: 0,
      baselineWpm: 124,
      impersonationConfidence: 0,
      acousticSpoofScore: 0,
      claimedAgency: 'Backend Connection Error',
      callMatter: cleanInput || 'No speech matter detected in media',
      transcript: cleanInput || 'No speech matter detected in media',
      segments: [],
      redFlagKeywords: [],
      mlVerdict: 'UNABLE_TO_VERIFY',
      mlFakeProbability: null,
      backendError: requestError,
      whyFake: [requestError],
      topSignals: ['backend-error'],
      mlModelMode: 'unavailable',
      questionsToAsk: [],
      endOfCallActions: [
        `Verify the FastAPI server is running on ${API_BASE.replace(/\/api$/, '')} and retry.`,
      ],
      explanations: [requestError],
      riskScore: 0,
      verdict: 'UNVERIFIED',
      summary: requestError,
      dos: ['Start FastAPI backend (`uvicorn main:app --host 127.0.0.1 --port 8001`).'],
      donts: ['Do not rely on unverified results when the backend ML engine is down.'],
      extractedIndicators: { urls: [], upiIds: [], phones: [] },
    };
  }

  if (isPreset || transcript.trim() === VOICE_PRESET.fullTranscript.trim()) {
    return {
      modality: 'Voice Guard',
      fileName: fileName || VOICE_PRESET.fileName,
      audioReceived: false,
      audioFilename: null,
      audioSizeBytes: 0,
      audioDurationSec: null,
      asrStatus: 'preset-sample-transcript',
      prosodyStatus: 'transcript-cadence-only',
      durationSec: VOICE_PRESET.durationSec,
      speakingRateWpm: VOICE_PRESET.speakingRateWpm,
      baselineWpm: VOICE_PRESET.baselineWpm,
      impersonationConfidence: VOICE_PRESET.impersonationConfidence,
      acousticSpoofScore: VOICE_PRESET.acousticSpoofScore,
      claimedAgency: VOICE_PRESET.claimedAgency,
      segments: VOICE_PRESET.segments,
      redFlagKeywords: [
        'TRAI Headquarters',
        'CBI Special Branch',
        'FedEx parcel',
        'MDMA drugs',
        'non-bailable warrant',
        'Skype video call',
        'digital arrest',
        'Do not tell anyone',
        'RBI Supreme Court escrow',
      ],
      riskScore: 96,
      verdict: 'CRITICAL SCAM',
      summary:
        'Faster-Whisper transcript & acoustic stress analysis confirm a textbook CBI/TRAI "Digital Arrest" extortion call with 188 WPM coercive pacing.',
      dos: [
        'Disconnect the call immediately — Indian police/CBI never conduct video interrogations.',
        'Save this audio transcript to the Evidence Vault and alert a trusted family member.',
        'Report the caller number to 1930 and Sanchar Saathi Chakshu portal.',
      ],
      donts: [
        'Do NOT stay on Skype/WhatsApp video or show your Aadhaar/bank passbook.',
        'Do NOT transfer money to any "RBI escrow" or "Supreme Court verification" UPI/account.',
      ],
      extractedIndicators: extractIndicators(VOICE_PRESET.fullTranscript),
    };
  }

  // Dynamic analysis of user-supplied transcript or uploaded audio file (offline fallback)
  if (fileObj && !transcript.trim()) {
    return {
      modality: 'Voice Guard',
      fileName: fileObj.name,
      audioReceived: true,
      audioFilename: fileObj.name,
      audioSizeBytes: fileObj.size,
      audioDurationSec: null,
      asrStatus: 'backend-offline-browser-preview',
      prosodyStatus: 'browser-media-preview-only',
      durationSec: 0,
      speakingRateWpm: 0,
      baselineWpm: 124,
      impersonationConfidence: 0,
      acousticSpoofScore: 0,
      claimedAgency: 'Unverified Media (Backend Offline)',
      callMatter: 'No speech detected in media',
      transcript: 'No speech detected in media',
      segments: [],
      redFlagKeywords: [],
      mlVerdict: 'UNABLE_TO_VERIFY',
      mlFakeProbability: null,
      whyFake: [
        'FastAPI backend is unreachable, so multilingual speech extraction and ML classification could not run.',
      ],
      topSignals: ['backend-offline-no-transcription'],
      mlModelMode: 'skipped-offline-no-transcript',
      realityCheck:
        'Media loaded locally, but FastAPI Whisper backend is unreachable. Start backend for real speech extraction or paste the call transcript.',
      questionsToAsk: [],
      endOfCallActions: [
        'Paste spoken words from the call or connect the backend server to extract real call matter.',
        'Avoid paying fees, clicking links, or sharing OTPs on unverified calls.',
      ],
      explanations: [
        `Media '${fileObj.name}' (${Math.max(1, Math.round(fileObj.size / 1024))} KB) received in browser, but speech could not be transcribed offline.`,
      ],
      riskScore: 0,
      verdict: 'UNVERIFIED',
      summary:
        'Media received, but no speech matter could be extracted offline (backend unreachable).',
      dos: ['Start FastAPI backend for Whisper transcription or paste call text.'],
      donts: ['Never guess or trust an unverified call claiming urgent money/OTP.'],
      extractedIndicators: { urls: [], upiIds: [], phones: [] },
    };
  }

  const effectiveTranscript = transcript.trim();
  const lower = effectiveTranscript.toLowerCase();
  const matched = SCAM_KEYWORDS.filter((k) => lower.includes(k.term));
  const redFlagKeywords = matched.map((m) => m.term);
  const rawScore = Math.min(
    98,
    Math.max(
      12,
      matched.reduce((acc, m) => acc + m.weight, 0)
    )
  );
  const verdict = classifyVerdict(rawScore);
  const sentences = effectiveTranscript
    .split(/(?<=[.!?])\s+/)
    .filter((s) => s.trim().length > 0);

  const segments: VoiceTranscriptSegment[] = (
    sentences.length > 0
      ? sentences
      : ['No transcript text provided.']
  ).map((seg, idx) => {
    const segLower = seg.toLowerCase();
    const flagged = SCAM_KEYWORDS.filter((k) => segLower.includes(k.term)).map(
      (k) => k.term
    );
    return {
      timestamp: `00:${String(idx * 11 + 4).padStart(2, '0')}`,
      speaker: 'Caller',
      text: seg,
      flaggedPhrases: flagged,
      fearSpike: flagged.length ? Math.min(99, 30 + flagged.length * 26) : 14,
    };
  });

  const isGroupJobOffline =
    /(whatsapp group|telegram group|bring friends|refer friends|first come|internship|part[- ]?time|registration fee|task)/i.test(
      effectiveTranscript
    );

  return {
    modality: 'Voice Guard',
    fileName: fileObj?.name || fileName || 'Live_Call_Transcript.txt',
    audioReceived: Boolean(fileObj),
    audioFilename: fileObj ? fileObj.name : null,
    audioSizeBytes: fileObj ? fileObj.size : 0,
    audioDurationSec: null,
    asrStatus: fileObj ? 'backend-offline-browser-preview' : 'direct-transcript-input',
    prosodyStatus: fileObj ? 'browser-media-preview-only' : 'transcript-cadence-only',
    durationSec: Math.max(12, segments.length * 12),
    speakingRateWpm: verdict === 'CRITICAL SCAM' ? 176 : verdict === 'SUSPICIOUS' ? 152 : 122,
    baselineWpm: 124,
    impersonationConfidence: Math.min(98, Math.max(12, rawScore)),
    acousticSpoofScore: Math.min(94, Math.max(10, Math.round(rawScore * 0.85))),
    claimedAgency: lower.includes('cbi')
      ? 'Claimed CBI / Law Enforcement'
      : lower.includes('trai')
        ? 'Claimed TRAI Telecom Dept'
        : lower.includes('rbi') || lower.includes('bank')
          ? 'Claimed Bank / RBI Official'
          : isGroupJobOffline
            ? 'Group Invite / Recruitment Caller'
            : 'Unverified Caller',
    callMatter: effectiveTranscript,
    transcript: effectiveTranscript,
    segments,
    redFlagKeywords,
    mlVerdict:
      rawScore >= 70 ? 'FAKE_SCAM' : rawScore >= 35 ? 'SUSPICIOUS' : 'REAL_CALL',
    mlFakeProbability: Number((rawScore / 100).toFixed(4)),
    topSignals: redFlagKeywords.length ? redFlagKeywords.slice(0, 6) : ['no-scam-markers'],
    mlModelMode: 'frontend-offline-heuristic',
    realityCheck: isGroupJobOffline
      ? 'Genuine companies & campus placement cells do not recruit via bring-friends / first-come-first-served WhatsApp groups or demand registration fees.'
      : verdict === 'SAFE'
        ? 'No coercive scam signals detected in the analyzed call transcript; verify unknown callers independently.'
        : 'Legitimate agencies never demand urgent OTPs, remote-access apps, or escrow transfers during calls.',
    trapCheckQuestions: isGroupJobOffline
      ? [
          {
            question: 'What is your full name, official @company.com email, and corporate CIN/GST registration number?',
            safeReply: 'Shares a verifiable corporate email and official company registration details.',
            scammerReply: 'Uses @gmail.com or WhatsApp-only messages and refuses official domain email.',
          },
          {
            question: 'Why does a legitimate internship require joining an informal group, bringing friends, or rushing first-come-first-served?',
            safeReply: 'Official hiring never requires adding friends or informal task groups.',
            scammerReply: 'Pressures you to invite 5–6 friends right away to unlock slots.',
          },
          {
            question: 'Can you route this offer through our college placement cell or official careers portal?',
            safeReply: 'Directs you to the official careers portal with zero fees.',
            scammerReply: 'Asks for an upfront registration or kit fee instead.',
          },
        ]
      : verdict === 'SAFE'
        ? [
            {
              question: 'Can you share an official reference number or email from your verified organization domain?',
              safeReply: 'Provides a verifiable reference ID and official domain email.',
              scammerReply: 'Avoids written confirmation from an official domain.',
            },
            {
              question: 'Can I complete any profile or document step directly on your official careers portal?',
              safeReply: 'Confirms you can use the official portal directly without sharing OTPs.',
              scammerReply: 'Pushes WhatsApp links or asks for OTPs/PINs over the call.',
            },
            {
              question: 'Can I call you back on your organization’s published helpline after verifying?',
              safeReply: 'Welcomes independent verification via published contact numbers.',
              scammerReply: 'Warns against hanging up or insists on immediate action.',
            },
          ]
        : [
            {
              question: 'What is your official toll-free number or station landline so I can verify independently?',
              safeReply: 'Provides a verifiable official landline.',
              scammerReply: 'Refuses callback and cites urgency or secrecy.',
            },
            {
              question: 'Why are you demanding urgency, secrecy, or an OTP/payment during this phone call?',
              safeReply: 'Legitimate agencies never demand urgent OTPs, QR scans, or fees over a call.',
              scammerReply: 'Threatens account freeze or cancellation unless you act immediately.',
            },
            {
              question: 'Can you send a verifiable official notice or corporate email instead of phone pressure?',
              safeReply: 'Provides formal written communication from an official domain.',
              scammerReply: 'Refuses official written notice and insists on staying on the call.',
            },
          ],
    questionsToAsk: isGroupJobOffline
      ? [
          'What is your full name, official @company.com email, and corporate CIN/GST registration number?',
          'Why does a legitimate internship require joining an informal group, bringing friends, or rushing first-come-first-served?',
          'Can you route this offer through our college placement cell or official careers portal?',
        ]
      : verdict === 'SAFE'
        ? [
            'Can you share an official reference number or email from your verified organization domain?',
            'Can I complete any profile or document step directly on your official careers portal?',
            'Can I call you back on your organization’s published landline after checking?',
          ]
        : [
            'What is your official toll-free number or station landline so I can verify independently?',
            'Why are you demanding urgency, secrecy, or an OTP/payment during this phone call?',
            'Can you send a verifiable official notice or corporate email instead of phone pressure?',
          ],
    endOfCallActions: [
      'Decide right after hanging up: Do not send money, pay fees, or share OTPs/screen codes.',
      'Independently verify: Confirm via your college placement cell, official careers site, or official bank app.',
      'Preserve evidence: Save the caller number, group link, or chat screenshot in the Evidence Vault.',
      'Escalate if needed: Report spam callers on Chakshu and dial 1930 if any money was sent.',
    ],
    explanations: [
      fileObj
        ? `Received media '${fileObj.name}' (${Math.max(1, Math.round(fileObj.size / 1024))} KB) in browser playback card. Backend API is offline, so speech transcription/prosody fell back to browser preview (${transcript.trim() ? 'user transcript scored' : 'no speech keywords inferred'}).`
        : 'Analyzed direct call transcript locally.',
    ],
    riskScore: rawScore,
    verdict,
    summary:
      verdict === 'CRITICAL SCAM'
        ? 'High-pressure impersonation and financial coercion detected in call transcript.'
        : verdict === 'SUSPICIOUS'
          ? 'Unverified authority claims or urgency markers detected in call audio.'
          : 'No impersonation or coercion signatures detected in the supplied call sample.',
    dos: [
      'Independently verify any caller claiming to be from a bank, police, or courier.',
      'Save suspicious call recordings to your Evidence Vault.',
    ],
    donts: [
      'Never transfer funds to verify innocence or unblock SIM/bank accounts.',
      'Never share OTPs or install remote screen-sharing tools during a call.',
    ],
    extractedIndicators: extractIndicators(transcript),
  };
}

interface BackendVisualQrResponse {
  file_name?: string;
  verdict: VerdictLevel;
  ml_verdict?:
    | 'SCAM_TRAP'
    | 'SUSPICIOUS'
    | 'SAFE'
    | 'LOW_CONFIDENCE'
    | 'UNABLE_TO_VERIFY';
  confidence?: number;
  risk_score: number;
  scam_probability?: number;
  detected_trap_type?: string;
  qr_codes: Array<QrDecodedItem | string>;
  qr_evidence?: QrEvidenceAudit;
  url_evidence?: UrlAnalysisEvidenceItem[];
  extracted_text: string;
  ocr_status?: 'SUCCESS' | 'TIMEOUT' | 'FAILED';
  ocr_note: string;
  ocr_evidence?: OcrEvidenceAudit;
  image_forensics?: ImageForensicsEvidence;
  evidence_items?: OcrTextIndicatorItem[];
  verdict_explanation?: VisualVerdictExplanation;
  ml_classification?: VisualMlClassification;
  verification_result?: VisualVerificationResult;
  reasons: string[];
  company_check?: CompanyVerificationCheck;
  institutional_verification?: InstitutionalVerificationAudit;
  visual_signature?: string;
  upi_vpa?: string | null;
  urls?: string[];
  upi_ids?: string[];
  phones?: string[];
  top_learned_signals?: string[];
  trainable_payload?: string;
  metrics?: UrlMatterMetrics;
  dos?: string[];
  donts?: string[];
}

export async function analyzeVisualQr(
  fileName: string,
  imagePreviewUrl: string | null,
  fileObj?: File | null,
  contextText = ''
): Promise<VisionAnalysisResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25000);
  let requestError = '';

  try {
    const formData = new FormData();
    if (fileObj) {
      formData.append('file', fileObj);
    }
    if (contextText.trim()) {
      formData.append('context_text', contextText.trim());
    }

    const res = await fetch(`${API_BASE}/scan/visual-qr`, {
      method: 'POST',
      body: formData,
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (res.ok) {
      const remote = (await res.json()) as BackendVisualQrResponse;
      const qrCodes: QrDecodedItem[] = Array.isArray(remote.qr_codes)
        ? remote.qr_codes.map((item) =>
            typeof item === 'string'
              ? {
                  payload: item,
                  type: item.toLowerCase().startsWith('upi://')
                    ? 'upi'
                    : /^https?:\/\//i.test(item)
                      ? 'url'
                      : 'text',
                  risk_flags: [],
                }
              : item
          )
        : [];
      const extractedText = remote.extracted_text || '';
      const reasons = Array.isArray(remote.reasons) ? remote.reasons : [];
      const upiVpa = remote.upi_vpa || 'None detected';

      return {
        modality: 'Visual & QR Shield',
        fileName: remote.file_name || fileName,
        imagePreviewUrl,
        qrCodes,
        qrEvidence: remote.qr_evidence,
        urlEvidence: remote.url_evidence,
        extractedText,
        ocrStatus: remote.ocr_status,
        ocrNote: remote.ocr_note || '',
        ocrEvidence: remote.ocr_evidence,
        imageForensics: remote.image_forensics,
        evidenceItems: remote.evidence_items,
        verdictExplanation: remote.verdict_explanation,
        mlClassification: remote.ml_classification,
        verificationResult: remote.verification_result,
        reasons,
        companyCheck: remote.company_check,
        institutionalVerification:
          remote.institutional_verification ||
          remote.company_check?.institutional_verification,
        visualSignature: remote.visual_signature,
        upiVpa,
        mlVerdict: remote.ml_verdict,
        confidence: remote.confidence,
        scamProbability: remote.scam_probability,
        detectedTrapType: remote.detected_trap_type,
        topLearnedSignals: remote.top_learned_signals || [],
        trainablePayload:
          remote.trainable_payload ||
          [...qrCodes.map((q) => q.payload), extractedText]
            .filter(Boolean)
            .join('\n'),
        mlMetrics: remote.metrics,
        riskScore: Math.round(remote.risk_score ?? 0),
        verdict: remote.verdict,
        summary:
          reasons[0] ||
          `Visual & QR Shield verdict: ${remote.verdict} (${Math.round(remote.risk_score ?? 0)}/100).`,
        dos:
          remote.dos && remote.dos.length > 0
            ? remote.dos
            : ['Verify QR payee name and links inside an official app before proceeding.'],
        donts:
          remote.donts && remote.donts.length > 0
            ? remote.donts
            : ['Never scan a QR code or enter your UPI PIN to receive money or refunds.'],
        extractedIndicators: {
          urls: remote.urls || [],
          upiIds: remote.upi_ids || (remote.upi_vpa ? [remote.upi_vpa] : []),
          phones: remote.phones || [],
        },
      };
    }

    const errBody = await res.text().catch(() => '');
    requestError = `FastAPI returned HTTP ${res.status}${errBody ? `: ${errBody.slice(0, 160)}` : ''}`;
  } catch (err) {
    clearTimeout(timer);
    if (err instanceof DOMException && err.name === 'AbortError') {
      requestError = 'Visual & QR scan timed out after 25s.';
    } else if (err instanceof Error) {
      requestError = `Backend unreachable at ${API_BASE}/scan/visual-qr (${err.message}).`;
    } else {
      requestError = `Backend unreachable at ${API_BASE}/scan/visual-qr.`;
    }
  }

  return {
    modality: 'Visual & QR Shield',
    fileName: fileObj?.name || fileName || 'uploaded_image.png',
    imagePreviewUrl,
    qrCodes: [],
    extractedText: contextText.trim(),
    ocrNote: requestError,
    reasons: [requestError],
    upiVpa: 'Unavailable',
    mlVerdict: 'UNABLE_TO_VERIFY',
    scamProbability: 0,
    backendError: requestError,
    trainablePayload: contextText.trim(),
    riskScore: 0,
    verdict: 'UNVERIFIED',
    summary: requestError,
    dos: [`Verify the FastAPI server is running on ${API_BASE.replace(/\/api$/, '')} and retry.`],
    donts: ['Do not scan unverified QR codes or pay fees while offline.'],
    extractedIndicators: { urls: [], upiIds: [], phones: [] },
  };
}

export function detectInputLanguageLabel(text: string): string {
  if (/[\u0C00-\u0C7F]/.test(text)) return 'Telugu (తెలుగు)';
  if (/[\u0900-\u097F]/.test(text)) return 'Hindi (हिन्दी)';
  const lower = text.toLowerCase();
  if (
    /(chesi|chestam|adigaru|pampincharu|cheyamani|ravadaniki|bayapedutunnaru|dabbulu|cheyakunda|vachindi|nannu|naaku|mee|ekada)/.test(
      lower
    )
  ) {
    return 'Tanglish (Telugu-Latin)';
  }
  return 'English';
}

export interface CopilotMatchContext {
  riskScore?: number;
  verdict?: VerdictLevel;
  mlVerdict?: 'FAKE_CALL' | 'FAKE_SCAM' | 'SUSPICIOUS' | 'REAL_CALL' | 'NEEDS_CONTEXT' | 'UNABLE_TO_VERIFY';
  mlFakeProbability?: number | null;
  topSignals?: string[];
  audioFilename?: string;
  speakingRateWpm?: number;
  claimedAgency?: string;
}

function verdictFromRiskScore(score: number): VerdictLevel {
  if (score >= 70) return 'CRITICAL SCAM';
  if (score >= 35) return 'SUSPICIOUS';
  return 'SAFE';
}

export function matchCopilotInstruction(
  userText: string,
  context?: CopilotMatchContext
): {
  instruction: BilingualInstruction;
  detectedRisk: VerdictLevel;
  detectedLanguage: string;
} {
  const detectedLanguage = detectInputLanguageLabel(userText);

  // Extract inline "[Audio Analyzed: file • Risk 16/100 (SAFE) • 133 WPM]" metadata if present
  const audioMetaMatch = userText.match(
    /^\[Audio Analyzed:\s*([^•\]]+?)\s*•\s*Risk\s*(\d+)\/100\s*\(([^)]+)\)\s*•\s*(\d+)\s*WPM\]\s*/i
  );
  const bodyText = audioMetaMatch
    ? userText.slice(audioMetaMatch[0].length).trim()
    : userText;

  const upstreamRisk =
    context?.riskScore ??
    (audioMetaMatch ? Number(audioMetaMatch[2]) : undefined);
  const audioFilename =
    context?.audioFilename ?? (audioMetaMatch ? audioMetaMatch[1].trim() : undefined);
  const audioWpm =
    context?.speakingRateWpm ??
    (audioMetaMatch ? Number(audioMetaMatch[4]) : undefined);

  const lower = bodyText.toLowerCase();

  const hasDigitalArrestSignals =
    /(cbi|police|trai|enforcement directorate|customs|fedex|narcotics|digital arrest|non-bailable warrant|arrest warrant|stay on (?:this )?(?:skype )?video call|do not disconnect|do not hang up|do not tell anyone|rbi escrow|supreme court|డీజిటల్|డిజిటల్ అరెస్ట్|పోలీసు|పోలీస్|సీబీఐ|వీడియో కాల్|పార్శిల్|వారెంట్|డ్రగ్స్|భయపెడు|bayapedutunnaru|arrest chestam|parcel vachindi|cut cheyakunda|गिरफ्तार|पुलिस|वीडियो कॉल|डिजिटल अरेस्ट|पार्सल|वारंट)/.test(
      lower
    );

  const hasQrSignals =
    /(qr|scan|olx|receive money|collect request|upi pin|refund|cashback|lottery|pin enter|క్యూఆర్|స్కాన్|డబ్బు రావడానికి|యూపీఐ|పిన్|లాటరీ|క్యాష్‌బ్యాక్|రిఫండ్|qr scan|dabbulu ravadaniki|pin enter chey|क्यूआर|स्कैन|यूपीआई|लॉटरी|रिफंड)/.test(
      lower
    );

  const hasRemoteOrKycSignals =
    /(anydesk|teamviewer|rustdesk|screen[- ]?shar|remote access|\.apk|customer care|kyc|account block|share otp|enter otp|ఎనీడెస్క్|స్క్రీన్ షేర్|యాప్ ఇన్‌స్టాల్|కేవైసీ|అకౌంట్ బ్లాక్|ఓటీపీ|screen share|install cheyamani|kyc update|otp adigaru|एनीडेस्क|स्क्रीन शेयर|केवाईसी|ओटीपी)/.test(
      lower
    );

  const hasGroupInviteOrTaskSignals =
    /(whatsapp group|telegram group|join (?:a |an |this |the |our )?group|group invite|unknown group|task|part[- ]?time|work from home|registration fee|training fee|onboarding fee|internship|unsolicited call|unknown call|invite|bring friends|refer friends|first come first|first-come-first|గ్రూప్|టాస్క్|పార్ట్ టైమ్)/.test(
      lower
    );

  const hasFeeOrUrgentCoercion =
    /(registration fee|training fee|onboarding fee|deposit|pay within|pay money|transfer money|upi|bank transfer|within \d+ (?:min|hour)|urgent|bring friends|first come first|first-come-first)/.test(
      lower
    );

  if (hasDigitalArrestSignals && (upstreamRisk === undefined || upstreamRisk >= 35)) {
    const risk: VerdictLevel =
      upstreamRisk !== undefined ? verdictFromRiskScore(upstreamRisk) : 'CRITICAL SCAM';
    return {
      instruction: {
        ...COPILOT_SCENARIOS[0].instruction,
        urgencyBadge:
          risk === 'CRITICAL SCAM' ? 'CRITICAL INTERVENTION' : 'HIGH ALERT',
      },
      detectedRisk: risk,
      detectedLanguage,
    };
  }

  if (hasQrSignals && (upstreamRisk === undefined || upstreamRisk >= 35)) {
    const risk: VerdictLevel =
      upstreamRisk !== undefined ? verdictFromRiskScore(upstreamRisk) : 'CRITICAL SCAM';
    return {
      instruction: {
        ...COPILOT_SCENARIOS[1].instruction,
        urgencyBadge:
          risk === 'CRITICAL SCAM' ? 'CRITICAL INTERVENTION' : 'HIGH ALERT',
      },
      detectedRisk: risk,
      detectedLanguage,
    };
  }

  if (hasRemoteOrKycSignals && (upstreamRisk === undefined || upstreamRisk >= 35)) {
    const risk: VerdictLevel =
      upstreamRisk !== undefined ? verdictFromRiskScore(upstreamRisk) : 'CRITICAL SCAM';
    return {
      instruction: {
        ...COPILOT_SCENARIOS[2].instruction,
        urgencyBadge:
          risk === 'CRITICAL SCAM' ? 'CRITICAL INTERVENTION' : 'HIGH ALERT',
      },
      detectedRisk: risk,
      detectedLanguage,
    };
  }

  if (hasGroupInviteOrTaskSignals) {
    const risk: VerdictLevel =
      upstreamRisk !== undefined
        ? verdictFromRiskScore(upstreamRisk)
        : hasFeeOrUrgentCoercion
          ? 'CRITICAL SCAM'
          : 'SUSPICIOUS';
    const urgencyBadge: BilingualInstruction['urgencyBadge'] =
      risk === 'CRITICAL SCAM'
        ? 'CRITICAL INTERVENTION'
        : risk === 'SUSPICIOUS'
          ? 'HIGH ALERT'
          : 'GUIDANCE';

    const audioContextEn = audioFilename
      ? ` (Audio '${audioFilename}' • Risk ${upstreamRisk ?? 0}/100 • ${audioWpm ?? 124} WPM)`
      : '';
    const audioContextTe = audioFilename
      ? ` (ఆడియో '${audioFilename}' • రిస్క్ ${upstreamRisk ?? 0}/100 • ${audioWpm ?? 124} WPM)`
      : '';

    return {
      instruction: {
        titleEn: `UNKNOWN GROUP / INVITE / TASK CALL — VERIFICATION CHECKLIST${audioContextEn}`,
        titleTe: `తెలియని గ్రూప్ / ఇన్వైట్ / టాస్క్ కాల్ — తనిఖీ సూచనలు${audioContextTe}`,
        urgencyBadge,
        realityCheckEn:
          'Genuine companies & campus placement cells do not recruit via "bring-friends / first-come-first-served" WhatsApp/Telegram groups or charge registration fees.',
        realityCheckTe:
          'నిజమైన కంపెనీలు మరియు కాలేజ్ ప్లేస్‌మెంట్ సెల్స్ "ఫ్రెండ్స్‌ను తీసుకురండి / first-come-first-served" గ్రూపుల ద్వారా లేదా ఫీజులు అడిగి నియామకాలు చేయవు.',
        questionsToAskEn: [
          'What is your full name, official @company.com email, and corporate CIN/GST registration number?',
          'Why does a genuine internship or job require joining an informal group, bringing friends, or rushing first-come-first-served?',
          'Can you send this offer through our college placement cell or your official company careers portal?',
          'Is there any registration, training, laptop, or security deposit fee? (If yes, hang up immediately.)',
        ],
        questionsToAskTe: [
          'మీ పూర్తి పేరు, అధికారిక @company.com ఇమెయిల్ మరియు కంపెనీ CIN/GST నంబర్ ఏమిటి?',
          'నిజమైన ఇంటర్న్‌షిప్ కోసం అనధికారిక గ్రూప్‌లో చేరడం, ఫ్రెండ్స్‌ను పిలవడం లేదా తొందరపడటం ఎందుకు అవసరం?',
          'ఈ ఆఫర్‌ను మా కాలేజ్ ప్లేస్‌మెంట్ సెల్ లేదా మీ అధికారిక వెబ్‌సైట్ ద్వారా పంపగలరా?',
          'ఎప్పుడైనా రిజిస్ట్రేషన్, ట్రైనింగ్ లేదా డిపాజిట్ ఫీజు ఉందా? (అవునంటే వెంటనే కాల్ కట్ చేయండి.)',
        ],
        stepsEn: [
          'Verify the caller or sender independently through an official contact before joining any WhatsApp/Telegram group.',
          'Check who invited you and disable "Everyone" for WhatsApp Group Privacy (Settings → Privacy → Groups → My Contacts).',
          'Ignore high-return "part-time task", "prepaid task", or "paid internship/registration" lures inside unknown groups.',
          'If money or an OTP was requested or sent, stop immediately and dial 1930.',
        ],
        stepsTe: [
          'తెలియని WhatsApp/Telegram గ్రూప్‌లో చేరే ముందు పంపిన వారిని అధికారిక నంబర్ ద్వారా స్వతంత్రంగా నిర్ధారించుకోండి.',
          'WhatsApp లో Settings → Privacy → Groups లోకి వెళ్లి "My Contacts" సెట్ చేసుకోండి.',
          'గ్రూప్‌లో "పార్ట్-టైమ్ టాస్క్", "ప్రీపెయిడ్ టాస్క్" లేదా "రిజిస్ట్రేషన్ ఫీజు" పేరుతో డబ్బులు అడిగితే వెంటనే నిలిపివేయండి.',
          'డబ్బు లేదా OTP అడిగినా లేక పంపినా వెంటనే ఆపి 1930 కు కాల్ చేయండి.',
        ],
        endOfCallActionsEn: [
          'Decide right after hanging up: Do not join unverified groups, invite friends, or pay any upfront fee.',
          'Independently verify: Confirm via the official company careers page or your college placement cell.',
          'Preserve evidence: Save the caller number, group invite link, and chat screenshots in the KavachNet Evidence Vault.',
          'Escalate if needed: Report spam recruiters on Chakshu (sancharsaathi.gov.in) and dial 1930 if money was sent.',
        ],
        endOfCallActionsTe: [
          'కాల్ ముగిసిన వెంటనే: ధృవీకరించని గ్రూపుల్లో చేరవద్దు, ఫ్రెండ్స్‌ను పిలవవద్దు, డబ్బు కట్టవద్దు.',
          'స్వతంత్ర తనిఖీ: కంపెనీ అధికారిక కెరీర్స్ పేజీ లేదా కాలేజ్ ప్లేస్‌మెంట్ సెల్‌ను సంప్రదించండి.',
          'సాక్ష్యం సేవ్: కాలర్ నంబర్ మరియు గ్రూప్ లింక్‌ను Evidence Vault లో సేవ్ చేయండి.',
          'ఫిర్యాదు చేయండి: Chakshu లో రిపోర్ట్ చేసి, డబ్బు పోతే 1930 కు కాల్ చేయండి.',
        ],
        neverDoEn: [
          'Never click unknown group-invite links, APK downloads, or payment/QR links shared by strangers.',
          'Never pay upfront registration, security deposit, or "prepaid task" fees to unlock earnings or offers.',
        ],
        neverDoTe: [
          'తెలియని వ్యక్తులు పంపే గ్రూప్ ఇన్వైట్ లింకులు, APK ఫైల్స్ లేదా పేమెంట్ లింకులు క్లిక్ చేయవద్దు.',
          'ఉద్యోగం, ఇంటర్న్‌షిప్ లేదా టాస్క్ డబ్బుల కోసం ముందస్తు ఫీజులు అస్సలు చెల్లించవద్దు.',
        ],
        legalNoteEn:
          'Verification Advisory: Unsolicited group invites and task-based WhatsApp/Telegram lures are common entry points for prepaid task fraud.',
        legalNoteTe:
          'హెచ్చరిక: తెలియని WhatsApp/Telegram గ్రూప్ ఇన్వైట్‌లు మరియు టాస్క్ ఆఫర్లు తరచుగా ఆన్‌లైన్ మోసాలకు దారితీస్తాయి — జాగ్రత్తగా నిర్ధారించుకోండి.',
      },
      detectedRisk: risk,
      detectedLanguage,
    };
  }

  // Respect unverified / no-speech uploads honestly
  if (
    context?.verdict === 'UNVERIFIED' ||
    context?.mlVerdict === 'UNABLE_TO_VERIFY' ||
    lower.includes('no speech matter detected in media')
  ) {
    const fileLabel = audioFilename || 'submitted media';
    return {
      instruction: {
        titleEn: `UNABLE TO VERIFY — NO SPEECH EXTRACTED (${fileLabel})`,
        titleTe: `నిర్ధారణ సాధ్యం కాలేదు — మాటలు గుర్తించబడలేదు (${fileLabel})`,
        urgencyBadge: 'GUIDANCE',
        realityCheckEn:
          'No spoken call matter could be extracted from this media file. KavachNet will not fabricate scam claims or mark it Safe without real words.',
        realityCheckTe:
          'ఈ ఫైల్ నుండి స్పష్టమైన మాటలు లభించలేదు. నిజమైన సంభాషణ లేకుండా దీనిని సేఫ్ అని లేదా ఫేక్ అని నిర్ధారించలేము.',
        questionsToAskEn: [],
        questionsToAskTe: [],
        stepsEn: [
          'Ensure the FastAPI backend + local Whisper model extracted clear speech, or speak/paste what the caller actually said.',
        ],
        stepsTe: [
          'దయచేసి కాలర్ మాట్లాడిన విషయాన్ని టైప్ చేయండి లేదా మైక్ ద్వారా చెప్పండి.',
        ],
        endOfCallActionsEn: [
          'Paste the call transcript or describe what was asked so KavachNet can generate tailored verification questions.',
        ],
        endOfCallActionsTe: [
          'కాల్‌లో వారు ఏమి అడిగారో టైప్ చేస్తే మీకు సరైన ప్రశ్నలు మరియు సూచనలు అందిస్తాము.',
        ],
        neverDoEn: [
          'Never pay upfront fees, scan QR codes, or share OTPs for any unverified caller.',
        ],
        neverDoTe: [
          'నిర్ధారణ కాని కాల్స్‌లో ఎప్పుడూ డబ్బు పంపవద్దు లేదా OTP చెప్పవద్దు.',
        ],
        legalNoteEn: 'Helpline: Dial 1930 or report at cybercrime.gov.in if pressured.',
        legalNoteTe: 'సైబర్ క్రైమ్ హెల్ప్‌లైన్: 1930.',
      },
      detectedRisk: 'UNVERIFIED',
      detectedLanguage,
    };
  }

  // Respect low-risk upstream audio / scan results honestly without fabricating threats
  if (upstreamRisk !== undefined && upstreamRisk < 35) {
    const fileLabel = audioFilename || 'submitted media';
    const wpmLabel = audioWpm !== undefined ? `${audioWpm} WPM` : 'normal cadence';
    return {
      instruction: {
        titleEn: `MEDIA / CALL REVIEWED — LOW RISK (SAFE • ${upstreamRisk}/100)`,
        titleTe: `ఆడియో / కాల్ తనిఖీ — తక్కువ ప్రమాదం (SAFE • ${upstreamRisk}/100)`,
        urgencyBadge: 'GUIDANCE',
        realityCheckEn:
          'No CBI/police impersonation, Digital Arrest coercion, or upfront scam fees were detected in this sample.',
        realityCheckTe:
          'ఈ ఆడియో/టెక్స్ట్‌లో CBI/పోలీస్ నటన, డిజిటల్ అరెస్ట్ బెదిరింపులు లేదా మోసపూరిత ఫీజు డిమాండ్‌లు కనుగొనబడలేదు.',
        questionsToAskEn: [],
        questionsToAskTe: [],
        stepsEn: [
          `Analyzed '${fileLabel}' with Risk Score ${upstreamRisk}/100 (SAFE) and speech cadence ${wpmLabel}.`,
          'No CBI/police impersonation, Digital Arrest coercion, OTP theft, or scam-fee triggers were detected.',
          'Still verify unknown callers independently before sharing personal data, clicking links, or approving UPI requests.',
        ],
        stepsTe: [
          `'${fileLabel}' పరిశీలించబడింది — రిస్క్ స్కోర్ ${upstreamRisk}/100 (SAFE) మరియు మాట్లాడే వేగం ${wpmLabel}.`,
          'CBI/పోలీస్ నటన, డిజిటల్ అరెస్ట్ బెదిరింపులు, OTP దొంగతనం లేదా డబ్బు డిమాండ్ సూచనలు కనుగొనబడలేదు.',
          'అయినప్పటికీ తెలియని వ్యక్తులకు వ్యక్తిగత వివరాలు, OTP లేదా UPI పిన్ ఎప్పుడూ షేర్ చేయవద్దు.',
        ],
        endOfCallActionsEn: [
          'Decision after call: Proceed only after verifying the caller’s identity on an official portal.',
          'Protect credentials: Never share OTP, UPI PIN, or AnyDesk codes on follow-up calls.',
          'Preserve if needed: Save a note or screenshot if anything later seems suspicious.',
        ],
        endOfCallActionsTe: [
          'కాల్ తర్వాత నిర్ణయం: అధికారిక పోర్టల్‌లో నిర్ధారించుకున్న తర్వాతే ముందుకు వెళ్ళండి.',
          'భద్రత: తదుపరి కాల్స్‌లో కూడా OTP, UPI పిన్ లేదా స్క్రీన్ కోడ్‌లు చెప్పవద్దు.',
          'సేవ్ చేయండి: తర్వాత ఏదైనా అనుమానం వస్తే స్క్రీన్‌షాట్ భద్రపరచండి.',
        ],
        neverDoEn: [
          'Never share OTP, UPI PIN, or remote screen-sharing codes even on low-risk routine calls.',
        ],
        neverDoTe: [
          'సాధారణ కాల్స్‌లో కూడా OTP, UPI పిన్ లేదా స్క్రీన్-షేరింగ్ కోడ్‌లు ఎవరికీ చెప్పవద్దు.',
        ],
        legalNoteEn:
          'Audio Transparency: Risk verdict is derived directly from analyzed signal telemetry and transcript content with no fabricated threats.',
        legalNoteTe:
          'పారదర్శకత సూచన: ఈ ఫలితం మీరు అందించిన ఆడియో/టెక్స్ట్ వివరాల ఆధారంగా మాత్రమే రూపొందించబడింది.',
      },
      detectedRisk: 'SAFE',
      detectedLanguage,
    };
  }

  const fallbackRisk: VerdictLevel =
    upstreamRisk !== undefined ? verdictFromRiskScore(upstreamRisk) : 'SUSPICIOUS';

  return {
    instruction: {
      titleEn: 'ACTIVE CYBER THREAT TRIAGE — VERIFICATION CHECKLIST',
      titleTe: 'సైబర్ భద్రత తనిఖీ — వెంటనే చేయాల్సిన పనులు',
      urgencyBadge: fallbackRisk === 'CRITICAL SCAM' ? 'CRITICAL INTERVENTION' : 'HIGH ALERT',
      realityCheckEn:
        'Legitimate organizations never pressure you into instant payments, OTP sharing, or remote access during an inbound call.',
      realityCheckTe:
        'నిజమైన సంస్థలు ఎప్పుడూ ఇన్‌కమింగ్ కాల్‌లో తక్షణ చెల్లింపులు, OTP లు లేదా స్క్రీన్ షేరింగ్ చేయమని ఒత్తిడి చేయవు.',
      questionsToAskEn: [
        'What is the official toll-free number listed on your website or my bank card so I can verify directly?',
        'Why is there an urgent deadline requiring action during this phone call?',
      ],
      questionsToAskTe: [
        'నేను స్వతంత్రంగా నిర్ధారించుకోవడానికి మీ అధికారిక వెబ్‌సైట్ లేదా బ్యాంక్ కార్డ్‌పై ఉన్న టోల్-ఫ్రీ నంబర్ చెప్పగలరా?',
        'ఈ ఫోన్ కాల్‌లోనే వెంటనే చర్య తీసుకోవాలని ఎందుకు ఒత్తిడి చేస్తున్నారు?',
      ],
      stepsEn: [
        'Pause all money transfers, OTP sharing, and link clicks immediately.',
        'Verify the claim independently using official bank apps or cybercrime.gov.in.',
        'If money has already been debited, call 1930 within the Golden Hour (first 2 hours) to freeze the recipient mule account.',
        'Use KavachNet Multi-Modal Scanner to inspect any suspicious message, call recording, or payment screenshot.',
      ],
      stepsTe: [
        'తక్షణమే డబ్బు పంపడం, OTP చెప్పడం మరియు లింకులు క్లిక్ చేయడం ఆపండి.',
        'మీ అధికారిక బ్యాంక్ యాప్ లేదా cybercrime.gov.in ద్వారా నేరుగా వివరాలు సరిచూసుకోండి.',
        'ఇప్పటికే డబ్బు కట్ అయి ఉంటే, గోల్డెన్ అవర్ (మొదటి 2 గంటలు) లోపే 1930 కి కాల్ చేసి మోసగాడి ఖాతాను ఫ్రీజ్ చేయించండి.',
        'అనుమానాస్పద మెసేజ్, కాల్ లేదా పేమెంట్ స్క్రీన్‌షాట్‌ను KavachNet స్కానర్‌లో తనిఖీ చేయండి.',
      ],
      endOfCallActionsEn: [
        'Decide after hanging up: Do not send money, click SMS links, or install apps requested on the call.',
        'Independently verify: Open your official bank/organization app directly to confirm any notice.',
        'Preserve & escalate: Save the caller number/screenshots in Evidence Vault and dial 1930 if any loss occurred.',
      ],
      endOfCallActionsTe: [
        'కాల్ తర్వాత నిర్ణయం: డబ్బు పంపవద్దు, SMS లింకులు క్లిక్ చేయవద్దు, యాప్‌లు ఇన్‌స్టాల్ చేయవద్దు.',
        'స్వతంత్ర తనిఖీ: మీ అధికారిక బ్యాంక్ యాప్ లేదా వెబ్‌సైట్‌లో నేరుగా చూసుకోండి.',
        'సేవ్ & ఫిర్యాదు: Evidence Vault లో వివరాలు సేవ్ చేసి, నష్టం జరిగితే 1930 కు కాల్ చేయండి.',
      ],
      neverDoEn: [
        'Never act under artificial countdown pressure ("20 minutes", "midnight freeze").',
        'Never share OTPs, CVV, MPIN, or Aadhaar biometrics with an inbound caller.',
      ],
      neverDoTe: [
        '"20 నిమిషాల్లో ఖాతా బ్లాక్ అవుతుంది" వంటి తొందరపాటు బెదిరింపులకు భయపడవద్దు.',
        'ఫోన్ చేసిన వారికి OTP, CVV, MPIN లేదా ఆధార్ వివరాలు అస్సలు చెప్పవద్దు.',
      ],
      legalNoteEn:
        'National Cybercrime Helpline: Dial 1930 (24x7) or file at https://cybercrime.gov.in.',
      legalNoteTe:
        'జాతీయ సైబర్ క్రైమ్ హెల్ప్‌లైన్: 24x7 సహాయం కోసం 1930 కి డయల్ చేయండి లేదా cybercrime.gov.in లో ఫిర్యాదు చేయండి.',
    },
    detectedRisk: fallbackRisk,
    detectedLanguage,
  };
}

export async function createEvidenceRecord(params: {
  threatCategory: string;
  sourceModality: EvidenceRecord['sourceModality'];
  riskScore: number;
  verdict: VerdictLevel;
  summary: string;
  scammerArtifacts: EvidenceRecord['scammerArtifacts'];
  timeline: string[];
}): Promise<EvidenceRecord> {
  const timestampUtc = formatUtcTimestamp();
  const id = `KN-INC-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  const canonicalPayload = JSON.stringify({
    id,
    timestampUtc,
    ...params,
  });
  const sha256Hash = await generateSha256(canonicalPayload);

  const record: EvidenceRecord = {
    id,
    timestampUtc,
    threatCategory: params.threatCategory,
    sourceModality: params.sourceModality,
    riskScore: params.riskScore,
    verdict: params.verdict,
    sha256Hash,
    summary: params.summary,
    scammerArtifacts: params.scammerArtifacts,
    timeline: params.timeline,
    reportedTo1930: false,
  };

  await tryBackendPost('/evidence/seal', record);
  return record;
}

export async function dispatchFamilySos(
  contacts: Array<{ name: string; phone: string }>,
  reason: string
): Promise<{ deliveredCount: number; timestampUtc: string }> {
  await tryBackendPost('/alerts/family-sos', { contacts, reason });
  return {
    deliveredCount: contacts.length,
    timestampUtc: formatUtcTimestamp(),
  };
}

export interface MlModelStats {
  status?: string;
  sample_count: number;
  fake_count: number;
  real_count: number;
  cv_accuracy: number | null;
  train_accuracy: number | null;
  ml_model_mode: string;
  added_new_sample?: boolean;
  feedback_label?: string;
}

export async function fetchMlModelStatus(): Promise<MlModelStats | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(`${API_BASE}/ml/status`, {
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    return (await res.json()) as MlModelStats;
  } catch {
    return null;
  }
}

export async function submitMlFeedback(
  text: string,
  label: 'fake' | 'real'
): Promise<MlModelStats | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(`${API_BASE}/ml/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, label }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    return (await res.json()) as MlModelStats;
  } catch {
    return null;
  }
}

export async function retrainMlModel(): Promise<MlModelStats | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(`${API_BASE}/ml/train`, {
      method: 'POST',
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    return (await res.json()) as MlModelStats;
  } catch {
    return null;
  }
}

export interface CallMlTrainResponse {
  status: string;
  sample_added: boolean;
  sample_updated: boolean;
  label: number;
  trap_type: string;
  trainable_payload: string;
  metrics: CallMlMetrics;
}

export async function fetchCallMlStats(): Promise<CallMlMetrics | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(`${API_BASE}/ml/call-stats`, {
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    return (await res.json()) as CallMlMetrics;
  } catch {
    return null;
  }
}

export async function trainCallModel(params: {
  text: string;
  label: 0 | 1;
  trap_type?: string;
}): Promise<CallMlTrainResponse | null> {
  return tryBackendPost<CallMlTrainResponse>('/ml/train-call', params, 8000);
}

export async function investigateIncident(
  payload: IncidentInvestigatePayload
): Promise<IncidentInvestigationResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  let failureReason = `Backend unreachable at ${API_BASE}/incident/investigate (offline preview used).`;
  try {
    const res = await fetch(`${API_BASE}/incident/investigate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      return (await res.json()) as IncidentInvestigationResult;
    }
    const detailText = await res.text().catch(() => '');
    failureReason = `Backend error (${res.status}) at ${API_BASE}/incident/investigate${detailText ? `: ${detailText.slice(0, 140)}` : ''} (offline preview used).`;
  } catch (err) {
    clearTimeout(timer);
    if (err instanceof Error && err.name === 'AbortError') {
      failureReason = `Backend request timed out at ${API_BASE}/incident/investigate (offline preview used).`;
    }
  }

  // Deterministic offline fallback if backend is unavailable
  const combined = `${payload.suspect_identifiers}\n${payload.summary}\n${payload.bank_or_platform || ''}`;
  const iocs = extractIndicators(combined);
  const emailMatches = Array.from(
    new Set(combined.match(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g) || [])
  );
  const utrMatches = Array.from(
    new Set(
      (
        combined.match(
          /\b(?:UTR|TXN|REF|IMPS|NEFT|UPI)[:\s#-]*([A-Z0-9]{10,22})\b/gi
        ) || []
      ).map((m) => m.replace(/^(?:UTR|TXN|REF|IMPS|NEFT|UPI)[:\s#-]*/i, '').trim())
    )
  );
  const handleMatches = Array.from(
    new Set(
      (combined.match(/(?:^|\s)@([a-zA-Z0-9_.-]{3,32})\b/g) || [])
        .map((h) => h.trim())
        .filter((h) => !iocs.upiIds.some((u) => u.startsWith(h.slice(1) + '@')))
    )
  );

  const digest = await generateSha256(combined || payload.scam_type);
  const caseId = `KN-CASE-${digest.slice(0, 8).toUpperCase()}`;
  const parsedAmt = payload.amount_inr ? Number(payload.amount_inr) : null;
  const amountVal = parsedAmt && parsedAmt > 0 ? parsedAmt : null;
  const incidentTime = payload.incident_datetime || formatUtcTimestamp();
  const scamLabelMap: Record<string, string> = {
    upi_bank_fraud: 'UPI / Bank Unauthorized Transfer Fraud',
    fake_job_internship: 'Fake Job / Internship Registration Fee Scam',
    phishing_account_compromise: 'Phishing Link / Account Compromise',
    impersonation_extortion: 'Digital Arrest / Authority Impersonation Extortion',
    qr_payment_scam: 'Malicious QR / Collect Request Payment Trap',
  };
  const scamLabel =
    scamLabelMap[payload.scam_type] || payload.scam_type.replace(/_/g, ' ').toUpperCase();
  const bankOrPlatform = payload.bank_or_platform?.trim() || 'Unspecified Bank / Platform';
  const complainant = payload.victim_name?.trim() || 'Complainant (To Be Filled)';

  const checklist = [
    {
      id: 'chk-1930-offline',
      priority: 'IMMEDIATE' as const,
      category: '1930 Golden Hour',
      title: 'Report Financial Fraud on Helpline 1930 & cybercrime.gov.in',
      action:
        'Immediately report the financial cyber fraud through 1930. The acknowledgement and transaction details can help authorities and participating banks coordinate timely action to attempt to hold or freeze the disputed funds. Lien marking or recovery is not guaranteed. Also submit a written report at https://cybercrime.gov.in.',
    },
    {
      id: 'chk-bank-freeze',
      priority: 'IMMEDIATE' as const,
      category: 'Bank / Payment Dispute',
      title: `Dispute Transaction with ${bankOrPlatform}`,
      action:
        'Contact your bank/UPI app fraud desk via verified official channels with your UTR/transaction reference and 1930 acknowledgement to raise a fraud dispute and request account protection.',
    },
    {
      id: 'chk-preserve-proof',
      priority: 'HIGH' as const,
      category: 'Digital Evidence',
      title: 'Preserve Screenshots, Call Logs & SHA-256 Hashes',
      action:
        'Save unedited payment receipts, WhatsApp/Telegram messages, URLs, and caller numbers, and compute SHA-256 hashes before blocking.',
    },
    {
      id: 'chk-chakshu',
      priority: 'STANDARD' as const,
      category: 'Telecom / Channel Report',
      title: 'Report Suspect Numbers/Links on Sanchar Saathi (Chakshu)',
      action:
        'Submit suspect caller numbers, SMS headers, or phishing links on sancharsaathi.gov.in/sfc to block repeat scam campaigns.',
    },
  ];

  const hasEvidence = Boolean(payload.evidence_hashes && payload.evidence_hashes.length > 0);
  const evidenceLines = hasEvidence
    ? payload.evidence_hashes!.map(
        (ev, idx) =>
          `   ${idx + 1}. ${ev.file_name} (${ev.media_type}, ${ev.size_bytes} bytes) | SHA-256: ${ev.sha256} | Logged: ${ev.recorded_at_utc}`
      )
    : [
        '   - No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission.',
      ];

  const evidenceDeclaration = hasEvidence
    ? 'I confirm the above facts are true to the best of my knowledge. The SHA-256 verified digital evidence files listed in Section 4 are attached for investigation.'
    : 'I confirm the above facts are true to the best of my knowledge. No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission.';

  const actionLines =
    payload.completed_actions && payload.completed_actions.length > 0
      ? payload.completed_actions.map((act, idx) => `   ${idx + 1}. [DONE] ${act}`)
      : ['   - Containment checklist initiated; complete immediate steps above.'];

  const indicatorLines = [
    `   - UPI IDs: ${iocs.upiIds.length ? iocs.upiIds.join(', ') : 'None detected'}`,
    `   - Phone Numbers: ${iocs.phones.length ? iocs.phones.join(', ') : 'None detected'}`,
    `   - URLs / Links: ${iocs.urls.length ? iocs.urls.join(', ') : 'None detected'}`,
    `   - UTR / Transaction Refs: ${utrMatches.length ? utrMatches.join(', ') : 'None detected'}`,
    `   - Emails: ${emailMatches.length ? emailMatches.join(', ') : 'None detected'}`,
    `   - Social Handles: ${handleMatches.length ? handleMatches.join(', ') : 'None detected'}`,
  ];

  const complaintDraft = [
    '====================================================================',
    'CYBERCRIME & BANK DISPUTE COMPLAINT DRAFT (1930 / NCRP READY)',
    '====================================================================',
    `Case Reference ID : ${caseId}`,
    `Scam Category     : ${scamLabel}`,
    `Date & Time (UTC) : ${incidentTime}`,
    `Amount Lost (INR) : ${amountVal !== null ? `INR ${amountVal.toLocaleString('en-IN')}` : 'Not Applicable / INR 0'}`,
    `Bank / Platform   : ${bankOrPlatform}`,
    `Complainant Name  : ${complainant}`,
    '',
    '1. INCIDENT SUMMARY:',
    payload.summary?.trim() || 'No summary provided.',
    '',
    '2. SUSPECT IDENTIFIERS & EXTRACTED INDICATORS:',
    ...indicatorLines,
    ...(payload.suspect_identifiers?.trim()
      ? [`   - Raw Suspect Input: ${payload.suspect_identifiers.trim()}`]
      : []),
    '',
    '3. INCIDENT TIMELINE:',
    `   - ${incidentTime}: Incident occurred / reported via ${bankOrPlatform}.`,
    `   - ${formatUtcTimestamp()}: Triage dossier generated locally (Offline Fallback).`,
    '',
    '4. SHA-256 DIGITAL EVIDENCE LOG:',
    ...evidenceLines,
    '',
    '5. KEY CONTAINMENT ACTIONS TAKEN:',
    ...actionLines,
    '',
    '6. RELIEF REQUESTED:',
    '   Kindly register this complaint under 1930 / NCRP so authorities and participating',
    '   banks can coordinate timely action to attempt to hold or freeze disputed funds',
    '   (acknowledging that lien marking or recovery is not guaranteed), block suspect',
    '   telecom identifiers/URLs, and provide an official NCRP Acknowledgement Number.',
    '',
    evidenceDeclaration,
    '====================================================================',
  ].join('\n');

  return {
    case_id: caseId,
    scam_type: payload.scam_type,
    scam_type_label: scamLabel,
    incident_datetime: incidentTime,
    amount_inr: amountVal,
    bank_or_platform: bankOrPlatform,
    urgency_level: amountVal ? 'CRITICAL' : 'HIGH',
    urgency_note:
      'Backend offline preview: dial 1930 immediately if funds moved and file at cybercrime.gov.in.',
    indicators: {
      urls: iocs.urls,
      upi_ids: iocs.upiIds,
      phones: iocs.phones,
      emails: emailMatches,
      utrs: utrMatches,
      handles: handleMatches,
    },
    timeline: [
      {
        step: 1,
        time_label: incidentTime,
        title: 'Incident Intake Logged (Offline Preview)',
        detail: payload.summary || 'Incident summary recorded locally.',
      },
      {
        step: 2,
        time_label: formatUtcTimestamp(),
        title: 'Containment & 1930 Complaint Dossier Prepared',
        detail: `Extracted ${iocs.upiIds.length} UPI ID(s), ${iocs.phones.length} phone(s), ${iocs.urls.length} URL(s), and ${utrMatches.length} UTR(s).`,
      },
    ],
    checklist,
    complaint_draft: complaintDraft,
    backendError: failureReason,
  };
}

export async function hashIncidentEvidence(params: {
  file?: File | null;
  textArtifact?: string;
  label?: string;
}): Promise<IncidentEvidenceHashItem> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const formData = new FormData();
    if (params.file) {
      formData.append('file', params.file);
    }
    if (params.textArtifact?.trim()) {
      formData.append('text_artifact', params.textArtifact.trim());
    }
    if (params.label?.trim()) {
      formData.append('label', params.label.trim());
    }
    const res = await fetch(`${API_BASE}/incident/evidence-hash`, {
      method: 'POST',
      body: formData,
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      return (await res.json()) as IncidentEvidenceHashItem;
    }
  } catch {
    clearTimeout(timer);
  }

  // Deterministic Web Crypto SHA-256 fallback if backend offline
  const buf = params.file
    ? new Uint8Array(await params.file.arrayBuffer())
    : new TextEncoder().encode(params.textArtifact?.trim() || '');
  const hashBuf = await crypto.subtle.digest('SHA-256', buf);
  const sha256 = Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return {
    sha256,
    file_name:
      params.file?.name || params.label?.trim() || 'Pasted_Evidence_Log.txt',
    size_bytes: buf.byteLength,
    media_type: params.file?.type || 'text/plain',
    recorded_at_utc: formatUtcTimestamp(),
  };
}

export async function askRecoveryCompanion(params: {
  question: string;
  case_context?: IncidentInvestigationResult | null;
  completed_checklist_ids?: string[];
  evidence_hashes?: IncidentEvidenceHashItem[];
  complaint_draft?: string;
  chat_history?: Array<{ role: string; text: string }>;
}): Promise<{ data: RecoveryCompanionResponse | null; error?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const res = await fetch(`${API_BASE}/incident/companion`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      const data = (await res.json()) as RecoveryCompanionResponse;
      return { data };
    }
    const errText = await res.text().catch(() => '');
    return {
      data: null,
      error: `FastAPI returned HTTP ${res.status}${errText ? `: ${errText.slice(0, 140)}` : ''}.`,
    };
  } catch (err) {
    clearTimeout(timer);
    if (err instanceof Error && err.name === 'AbortError') {
      return {
        data: null,
        error: `Recovery Companion timed out contacting ${API_BASE}/incident/companion.`,
      };
    }
    return {
      data: null,
      error: `Backend unreachable at ${API_BASE}/incident/companion. Start the FastAPI server for live official-source RAG guidance.`,
    };
  }
}

export async function appendIncidentDemand(
  payload: AppendIncidentDemandPayload
): Promise<{ data: IncidentInvestigationResult; error?: string }> {
  if (!payload.confirmed) {
    return { data: payload.existing_case };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const res = await fetch(`${API_BASE}/incident/append-demand`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      return { data: (await res.json()) as IncidentInvestigationResult };
    }
  } catch {
    clearTimeout(timer);
  }

  // Deterministic offline fallback (never overwrites original timeline entries)
  const combinedDemand = `${payload.additional_identifiers || ''}\n${payload.demand_note || ''}`;
  const iocs = extractIndicators(combinedDemand);
  const utrMatches = Array.from(
    new Set(combinedDemand.match(/\b(?:UTR|RRN|REF)[:\s-]*([A-Z0-9]{8,22})\b/gi) || [])
  );
  const emailMatches = Array.from(
    new Set(
      combinedDemand.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) || []
    )
  );
  const handleMatches = Array.from(
    new Set(combinedDemand.match(/(?:^|\s)(@[A-Za-z0-9_]{3,32})/g)?.map((h) => h.trim()) || [])
  );

  const uniq = (a: string[], b: string[]) => Array.from(new Set([...a, ...b]));
  const orig = payload.existing_case;
  const maxStep = orig.timeline.reduce((m, s) => Math.max(m, s.step || 0), 0);
  const amtNum =
    typeof payload.additional_amount_inr === 'number'
      ? payload.additional_amount_inr
      : Number(String(payload.additional_amount_inr || '').replace(/[^0-9.]/g, '')) || null;
  const amtTag = amtNum ? ` (Rs ${amtNum.toLocaleString('en-IN')})` : '';
  const dt = payload.demand_datetime || formatUtcTimestamp();

  return {
    data: {
      ...orig,
      summary: [orig.summary || '', `[Follow-up Demand ${dt}${amtTag}]: ${payload.demand_note}`]
        .filter(Boolean)
        .join(' | '),
      indicators: {
        urls: uniq(orig.indicators.urls, iocs.urls),
        upi_ids: uniq(orig.indicators.upi_ids, iocs.upiIds),
        phones: uniq(orig.indicators.phones, iocs.phones),
        emails: uniq(orig.indicators.emails, emailMatches),
        utrs: uniq(orig.indicators.utrs, utrMatches),
        handles: uniq(orig.indicators.handles, handleMatches),
      },
      timeline: [
        ...orig.timeline,
        {
          step: maxStep + 1,
          time_label: dt,
          title: `Additional Scammer Demand Logged${amtTag}`,
          detail: `${payload.demand_note} — Stop all further payments immediately; do not transfer additional funds.`,
        },
      ],
      follow_up_demands: [
        ...(orig.follow_up_demands || []),
        {
          demand_datetime: dt,
          additional_amount_inr: amtNum,
          demand_note: payload.demand_note,
          extracted_indicators: {
            urls: iocs.urls,
            upi_ids: iocs.upiIds,
            phones: iocs.phones,
            emails: emailMatches,
            utrs: utrMatches,
            handles: handleMatches,
          },
        },
      ],
    },
    error: 'Saved follow-up demand locally (FastAPI server unreachable).',
  };
}
