import React, { useEffect, useRef, useState } from 'react';
import {
  AudioLines,
  BrainCircuit,
  Camera,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileLock2,
  Globe2,
  HelpCircle,
  Layers,
  Link2,
  MessageSquareWarning,
  Mic,
  QrCode,
  ScanSearch,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import { RadialGauge } from '../components/RadialGauge';
import { SeverityBadge } from '../components/SeverityBadge';
import {
  analyzeUrlMatter,
  analyzeVisualQr,
  analyzeVoiceCall,
  extractUrlsFromText,
  fetchCallMlStats,
  fetchUrlMatterStats,
  trainCallModel,
  trainUrlMatterModel,
} from '../services/api';
import type {
  CallMlMetrics,
  NlpAnalysisResult,
  ScannerTab,
  UnifiedScanResult,
  UrlMatterMetrics,
  UrlMatterTrainingStatus,
  VisionAnalysisResult,
  VoiceAnalysisResult,
} from '../types/kavach';

interface ScannerViewProps {
  activeTab: ScannerTab;
  onChangeTab: (tab: ScannerTab) => void;
  onSaveToVault: (result: UnifiedScanResult) => Promise<void>;
  onEscalateToCopilot: (result: UnifiedScanResult) => void;
}

export const ScannerView: React.FC<ScannerViewProps> = ({
  activeTab,
  onChangeTab,
  onSaveToVault,
  onEscalateToCopilot,
}) => {
  // Tab A: Minimal Link / Full Matter ML Scanner state
  const [smsText, setSmsText] = useState('');
  const [uploadedMatterFileName, setUploadedMatterFileName] = useState<string | null>(
    null
  );
  const [urlMatterStats, setUrlMatterStats] = useState<UrlMatterMetrics | null>(
    null
  );
  const [showTrainingProof, setShowTrainingProof] = useState(false);
  const [urlMatterTrainBusy, setUrlMatterTrainBusy] = useState(false);
  const [urlMatterTrainNotice, setUrlMatterTrainNotice] = useState<string | null>(
    null
  );
  const [nlpResult, setNlpResult] = useState<NlpAnalysisResult | null>(null);
  const [nlpLoading, setNlpLoading] = useState(false);

  // Tab B: Minimal Voice Guard state (empty by default)
  const [voiceFileName, setVoiceFileName] = useState('');
  const [voiceFileObj, setVoiceFileObj] = useState<File | null>(null);
  const [voiceAudioPreviewUrl, setVoiceAudioPreviewUrl] = useState<string | null>(
    null
  );
  const [voiceTranscript, setVoiceTranscript] = useState('');
  const [editableCallMatter, setEditableCallMatter] = useState('');
  const [reanalyzingMatter, setReanalyzingMatter] = useState(false);
  const [voiceResult, setVoiceResult] = useState<VoiceAnalysisResult | null>(null);
  const [voiceLoading, setVoiceLoading] = useState(false);
  const [showCallQuestions, setShowCallQuestions] = useState(false);

  // Trainable Call Authenticity ML Model state
  const [callMlStats, setCallMlStats] = useState<CallMlMetrics | null>(null);
  const [showCallTrainingProof, setShowCallTrainingProof] = useState(false);
  const [mlTrainingBusy, setMlTrainingBusy] = useState(false);
  const [mlTrainNotice, setMlTrainNotice] = useState<string | null>(null);

  useEffect(() => {
    void fetchCallMlStats().then((stats) => {
      if (stats) setCallMlStats(stats);
    });
  }, []);

  // Tab C: Minimal Visual & QR Shield state
  const [visionFileName, setVisionFileName] = useState('');
  const [uploadedFileObj, setUploadedFileObj] = useState<File | null>(null);
  const [uploadedImgUrl, setUploadedImgUrl] = useState<string | null>(null);
  const [editableVisualText, setEditableVisualText] = useState('');
  const [visionResult, setVisionResult] = useState<VisionAnalysisResult | null>(
    null
  );
  const [visionLoading, setVisionLoading] = useState(false);
  const [visionTrainBusy, setVisionTrainBusy] = useState(false);
  const [visionTrainNotice, setVisionTrainNotice] = useState<string | null>(
    null
  );
  const [visionTrainingStatus, setVisionTrainingStatus] =
    useState<UrlMatterTrainingStatus | null>(null);
  const [showVisualEvidenceBreakdown, setShowVisualEvidenceBreakdown] =
    useState(false);

  // Shared fusion & vault state
  const [latestFusion, setLatestFusion] = useState<UnifiedScanResult | null>(
    null
  );
  const [savingVault, setSavingVault] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  const visionFileInputRef = useRef<HTMLInputElement | null>(null);
  const voiceFileInputRef = useRef<HTMLInputElement | null>(null);
  const matterFileInputRef = useRef<HTMLInputElement | null>(null);

  // Fetch live URL-Matter ML stats on mount (leave input empty by default)
  useEffect(() => {
    void fetchUrlMatterStats().then((stats) => {
      if (stats) setUrlMatterStats(stats);
    });
  }, []);

  const liveExtractedUrls = extractUrlsFromText(smsText);

  const handleRunNlp = async (matter = smsText) => {
    setNlpLoading(true);
    setSavedNotice(null);
    const res = await analyzeUrlMatter(matter);
    setNlpResult(res);
    if (res.mlMetrics) {
      setUrlMatterStats(res.mlMetrics);
    }
    setLatestFusion(res);
    setNlpLoading(false);
  };

  const handleClearMatterInput = () => {
    setSmsText('');
    setUploadedMatterFileName(null);
    setUrlMatterTrainNotice(null);
    setNlpResult(null);
  };

  const handleMatterFileUpload = async (
    e: React.ChangeEvent<HTMLInputElement>
  ) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const rawContent = await file.text();
      const trimmed = rawContent.slice(0, 12000).trim();
      if (!trimmed) {
        setUrlMatterTrainNotice(`Uploaded file "${file.name}" had no readable text.`);
        return;
      }
      setUploadedMatterFileName(file.name);
      setSmsText(trimmed);
      setUrlMatterTrainNotice(null);
      void handleRunNlp(trimmed);
    } catch {
      setUrlMatterTrainNotice(`Could not read text from "${file.name}".`);
    }
  };

  const handleTrainUrlMatter = async (label: 0 | 1) => {
    const payloadText = (nlpResult?.trainablePayload || smsText || '').trim();
    if (payloadText.length < 4) {
      setUrlMatterTrainNotice('Enter or upload text before training.');
      return;
    }
    setUrlMatterTrainBusy(true);
    setUrlMatterTrainNotice(null);
    const prevCount = urlMatterStats?.total_samples;
    const res = await trainUrlMatterModel({
      text: payloadText,
      label,
      trap_type: label === 0 ? 'safe_official_resource' : undefined,
    });
    if (!res) {
      setUrlMatterTrainBusy(false);
      setUrlMatterTrainNotice(
        'Backend unreachable: start FastAPI (`uvicorn main:app`) to retrain.'
      );
      return;
    }
    setUrlMatterStats(res.metrics);
    const rescored = await analyzeUrlMatter(smsText || payloadText);
    setNlpResult(rescored);
    setLatestFusion(rescored);
    setUrlMatterTrainBusy(false);
    const countText =
      prevCount !== undefined
        ? `${prevCount} -> ${res.metrics.total_samples} samples`
        : `${res.metrics.total_samples} samples`;
    setUrlMatterTrainNotice(
      `Trained as ${label === 1 ? 'SCAM' : 'SAFE'} (${countText}). Input re-scored.`
    );
  };

  const handleRunVoice = async (
    file = voiceFileName,
    transcript = voiceTranscript,
    fileObj = voiceFileObj
  ) => {
    setVoiceLoading(true);
    setSavedNotice(null);
    setShowCallQuestions(false);
    setMlTrainNotice(null);
    const res = await analyzeVoiceCall(file, transcript, false, fileObj);
    setVoiceResult(res);
    if (res.mlMetrics) {
      setCallMlStats(res.mlMetrics);
    }
    const extractedMatter = res.callMatter || res.transcript || '';
    const hasSpeech =
      res.speechDetected ??
      Boolean(
        extractedMatter &&
          extractedMatter.toLowerCase() !== 'no speech detected in media' &&
          extractedMatter.toLowerCase() !== 'no speech matter detected in media'
      );
    setEditableCallMatter(hasSpeech ? extractedMatter : '');
    if (hasSpeech && fileObj && !transcript.trim()) {
      setVoiceTranscript(extractedMatter);
    }
    setLatestFusion(res);
    setVoiceLoading(false);
  };

  const handleReanalyzeCallMatter = async () => {
    const edited = editableCallMatter.trim();
    if (!edited) return;
    setReanalyzingMatter(true);
    setShowCallQuestions(false);
    setMlTrainNotice(null);
    const rescored = await analyzeVoiceCall(
      voiceFileName || 'Live_Call_Transcript.txt',
      '',
      false,
      null,
      edited
    );
    setVoiceResult((prev) =>
      prev
        ? {
            ...rescored,
            audioReceived: prev.audioReceived,
            audioFilename: prev.audioFilename,
            audioSizeBytes: prev.audioSizeBytes,
            audioDurationSec: prev.audioDurationSec,
            asrStatus: 'user-transcript-override',
          }
        : rescored
    );
    setLatestFusion(rescored);
    setReanalyzingMatter(false);
  };

  const handleTrainCallModel = async (label: 0 | 1) => {
    const sampleText = (
      editableCallMatter ||
      voiceResult?.callMatter ||
      voiceResult?.transcript ||
      voiceTranscript ||
      ''
    ).trim();
    if (
      sampleText.length < 4 ||
      sampleText.toLowerCase() === 'no speech detected in media' ||
      sampleText.toLowerCase() === 'no speech matter detected in media'
    ) {
      setMlTrainNotice('Extract or enter spoken call matter before training.');
      return;
    }
    setMlTrainingBusy(true);
    setMlTrainNotice(null);
    const prevCount = callMlStats?.total_samples;
    const res = await trainCallModel({
      text: sampleText,
      label,
    });
    if (!res) {
      setMlTrainingBusy(false);
      setMlTrainNotice(
        'Backend unreachable: start FastAPI (`uvicorn main:app`) to retrain.'
      );
      return;
    }
    setCallMlStats(res.metrics);
    const rescored = await analyzeVoiceCall(
      voiceFileName || 'Live_Call_Transcript.txt',
      sampleText,
      false,
      null
    );
    setVoiceResult((prev) =>
      prev
        ? {
            ...rescored,
            audioReceived: prev.audioReceived,
            audioFilename: prev.audioFilename,
            audioSizeBytes: prev.audioSizeBytes,
            audioDurationSec: prev.audioDurationSec,
            asrStatus: prev.asrStatus,
            detectedLanguage: prev.detectedLanguage,
          }
        : rescored
    );
    setLatestFusion(rescored);
    setMlTrainingBusy(false);
    const countLabel =
      prevCount !== undefined
        ? `${prevCount} -> ${res.metrics.total_samples} samples`
        : `${res.metrics.total_samples} samples`;
    setMlTrainNotice(
      `Trained as ${label === 1 ? 'FAKE CALL' : 'REAL CALL'} (${countLabel}). Call re-scored.`
    );
  };

  const clearVoiceInput = () => {
    if (voiceAudioPreviewUrl) {
      URL.revokeObjectURL(voiceAudioPreviewUrl);
    }
    setVoiceAudioPreviewUrl(null);
    setVoiceFileObj(null);
    setVoiceFileName('');
    setVoiceTranscript('');
    setEditableCallMatter('');
    setVoiceResult(null);
    setShowCallQuestions(false);
    setMlTrainNotice(null);
  };

  const selectVoiceMediaFile = (file: File | undefined | null) => {
    if (!file) return;
    if (voiceAudioPreviewUrl) {
      URL.revokeObjectURL(voiceAudioPreviewUrl);
    }
    const mediaUrl = URL.createObjectURL(file);
    setVoiceAudioPreviewUrl(mediaUrl);
    setVoiceFileObj(file);
    setVoiceFileName(file.name);
    setVoiceTranscript('');
    void handleRunVoice(file.name, '', file);
  };

  const handleVoiceFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    selectVoiceMediaFile(file);
  };

  const handleVoiceDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    selectVoiceMediaFile(file);
  };

  const clearVisionInput = () => {
    if (uploadedImgUrl) {
      URL.revokeObjectURL(uploadedImgUrl);
    }
    setUploadedImgUrl(null);
    setUploadedFileObj(null);
    setVisionFileName('');
    setEditableVisualText('');
    setVisionResult(null);
    setVisionTrainNotice(null);
    setVisionTrainingStatus(null);
    setShowVisualEvidenceBreakdown(false);
  };

  const handleRunVision = async (
    file = visionFileName,
    previewUrl = uploadedImgUrl,
    fileObj = uploadedFileObj
  ) => {
    if (!fileObj) return;
    setVisionLoading(true);
    setSavedNotice(null);
    setVisionTrainNotice(null);
    const res = await analyzeVisualQr(file, previewUrl, fileObj);
    setVisionResult(res);
    setEditableVisualText(res.extractedText || '');
    if (res.mlMetrics) {
      setUrlMatterStats(res.mlMetrics);
    }
    setLatestFusion(res);
    setVisionLoading(false);
  };

  const handleSelectVisionFile = (file: File | undefined | null) => {
    if (!file) return;
    if (uploadedImgUrl) {
      URL.revokeObjectURL(uploadedImgUrl);
    }
    const objectUrl = URL.createObjectURL(file);
    setUploadedFileObj(file);
    setVisionFileName(file.name);
    setUploadedImgUrl(objectUrl);
    setVisionResult(null);
    setEditableVisualText('');
    setVisionTrainNotice(null);
    setVisionTrainingStatus(null);
    setShowVisualEvidenceBreakdown(false);
  };

  const handleVisionFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    handleSelectVisionFile(file);
  };

  const handleVisionDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    handleSelectVisionFile(file);
  };

  const handleTrainVisualMatter = async (label: 0 | 1) => {
    const qrPart = (visionResult?.qrCodes || [])
      .map((q) => q.payload)
      .filter(Boolean)
      .join(' ');
    const textPart = editableVisualText.trim();
    const payloadText =
      [qrPart, textPart].filter(Boolean).join('\n').trim() ||
      (visionResult?.trainablePayload || '').trim() ||
      (visionResult?.visualSignature || '').trim();
    if (payloadText.length < 4) {
      setVisionTrainNotice(
        'No QR payload or extracted text available to train (at least 4 characters needed).'
      );
      return;
    }
    setVisionTrainBusy(true);
    setVisionTrainNotice(null);
    setVisionTrainingStatus(null);
    const prevCount = urlMatterStats?.total_samples;
    const res = await trainUrlMatterModel({
      text: payloadText,
      label,
      trap_type: label === 0 ? 'safe_official_resource' : undefined,
    });
    if (!res) {
      setVisionTrainBusy(false);
      setVisionTrainNotice(
        'Backend unreachable: start FastAPI (`uvicorn main:app`) to retrain.'
      );
      return;
    }
    setUrlMatterStats(res.metrics);

    // Immediately re-scan using the reloaded .joblib classifier so the demo reflects the new verdict cleanly
    const rescored = uploadedFileObj
      ? await analyzeVisualQr(
          visionFileName || uploadedFileObj.name,
          uploadedImgUrl,
          uploadedFileObj,
          textPart && textPart !== (visionResult?.extractedText || '').trim()
            ? textPart
            : ''
        )
      : null;

    if (rescored) {
      setVisionResult(rescored);
      setLatestFusion(rescored);
    } else {
      const fallback = await analyzeUrlMatter(payloadText);
      setVisionResult((prev) =>
        prev
          ? {
              ...prev,
              verdict: fallback.verdict,
              riskScore: fallback.riskScore,
              mlVerdict:
                fallback.verdict === 'CRITICAL SCAM'
                  ? 'SCAM_TRAP'
                  : fallback.verdict === 'SUSPICIOUS'
                    ? 'SUSPICIOUS'
                    : 'SAFE',
              scamProbability: fallback.scamProbability,
              detectedTrapType: fallback.detectedTrapType,
              reasons: fallback.realityCheck
                ? [fallback.realityCheck]
                : prev.reasons,
              trainablePayload: payloadText,
              mlMetrics: res.metrics,
            }
          : prev
      );
    }

    setVisionTrainBusy(false);
    setVisionTrainingStatus(res.training_status || null);
    const countLabel =
      prevCount !== undefined
        ? `${prevCount} -> ${res.metrics.total_samples} samples`
        : `${res.metrics.total_samples} samples`;
    const activeMlLabel = rescored?.mlClassification
      ? `${rescored.mlClassification.ml_verdict} (${(rescored.mlClassification.scam_probability * 100).toFixed(1)}% scam prob, ${rescored.mlClassification.model_version || res.metrics.model_version || 'updated model'})`
      : res.metrics.model_version || 'updated model';
    const caveat =
      rescored && rescored.verdict === 'NEEDS_CONTEXT' && label === 0
        ? ' • Overall verdict stays NEEDS_CONTEXT until official domain ownership is independently verified.'
        : '';
    setVisionTrainNotice(
      `Trained as ${label === 1 ? 'SCAM' : 'SAFE'} (${countLabel}). Re-scan used ${activeMlLabel}${caveat}`
    );
  };

  const handleSaveVault = async (result: UnifiedScanResult) => {
    setSavingVault(true);
    await onSaveToVault(result);
    setSavingVault(false);
    setSavedNotice(
      `Sealed "${result.modality}" forensic snapshot into SHA-256 Evidence Vault.`
    );
  };

  const tabs: Array<{
    id: ScannerTab;
    label: string;
    short: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    {
      id: 'nlp',
      label: 'Tab A: NLP Scam & URL Phishing Shield',
      short: 'NLP & URL Shield',
      icon: Link2,
    },
    {
      id: 'voice',
      label: 'Tab B: Voice Call & Digital Arrest Guard',
      short: 'Voice Guard',
      icon: Mic,
    },
    {
      id: 'vision',
      label: 'Tab C: Scam Posts, Screenshots OCR & QR Risk Scanner',
      short: 'Visual & QR Shield',
      icon: QrCode,
    },
    {
      id: 'fusion',
      label: 'Tab D: Unified Risk Fusion Output',
      short: 'Risk Fusion',
      icon: Layers,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
            Multi-Modal AI Threat Scanner
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inspect SMS/WhatsApp text, phishing URLs, call recordings, and UPI
            screenshots inside one unified XAI workspace.
          </p>
        </div>

        {latestFusion && (
          <div className="flex items-center gap-3 rounded-xl border border-sky-400/20 bg-slate-900/80 px-3.5 py-2">
            <div className="text-right">
              <div className="text-[10px] uppercase text-slate-400">
                Latest Fusion Score
              </div>
              <div className="font-mono text-sm font-bold text-white">
                {latestFusion.riskScore}/100
              </div>
            </div>
            <SeverityBadge verdict={latestFusion.verdict} size="md" />
          </div>
        )}
      </div>

      {/* 4-Tab Bar */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => onChangeTab(tab.id)}
              className={`flex items-center gap-2.5 rounded-xl px-3.5 py-3 text-left border transition cursor-pointer ${
                active
                  ? 'bg-cyan-500/15 border-cyan-400/50 text-white shadow-md shadow-cyan-500/10'
                  : 'kavach-card text-slate-400 hover:text-slate-100 hover:border-sky-400/30'
              }`}
            >
              <div
                className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${
                  active
                    ? 'bg-cyan-500/25 text-cyan-300'
                    : 'bg-slate-900 text-slate-400'
                }`}
              >
                <Icon className="h-4 w-4" />
              </div>
              <div className="min-w-0">
                <div className="text-xs font-bold truncate">{tab.short}</div>
                <div className="text-[10px] text-slate-400 truncate hidden sm:block">
                  {tab.label}
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {savedNotice && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <span className="flex items-center gap-2 font-medium">
            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
            {savedNotice}
          </span>
          <button
            onClick={() => setSavedNotice(null)}
            className="text-emerald-300 hover:text-white font-semibold"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* TAB A: LINK / FULL MATTER SCAM ML SCANNER */}
      {activeTab === 'nlp' && (
        <div className="space-y-4">
          {/* Compact Header Bar + On-Demand Model Training Proof Trigger */}
          <div className="kavach-card rounded-2xl border-cyan-500/20 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 border border-cyan-400/35 text-cyan-300 shrink-0">
                <BrainCircuit className="h-4 w-4" />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-bold text-white">
                  Link &amp; Full Matter ML Scanner
                </h2>
                {nlpResult && (
                  <span
                    className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      nlpResult.isFallback
                        ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                        : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                    }`}
                  >
                    {nlpResult.isFallback ? 'Offline Fallback' : 'Live ML Backend'}
                  </span>
                )}
              </div>
            </div>

            <button
              type="button"
              onClick={() => setShowTrainingProof(true)}
              className="inline-flex items-center gap-2 rounded-xl border border-cyan-400/35 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-1.5 font-mono text-[11px] font-semibold text-cyan-200 transition cursor-pointer"
            >
              <BrainCircuit className="h-3.5 w-3.5 text-cyan-300" />
              <span>Model Training Proof</span>
              {urlMatterStats && (
                <span className="text-slate-300">
                  • {(urlMatterStats.accuracy * 100).toFixed(1)}% Acc •{' '}
                  {(urlMatterStats.f1 * 100).toFixed(1)}% F1 •{' '}
                  {urlMatterStats.total_samples} Samples
                </span>
              )}
            </button>
          </div>

          {/* Clean Two-Column Layout */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Left Column: Clean Empty Input + Minimal File Upload */}
            <div className="lg:col-span-6 kavach-card rounded-2xl p-5 space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <label className="text-xs font-semibold text-slate-300">
                  Link or Full Message / Offer Matter
                </label>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => matterFileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:border-cyan-400/50 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition cursor-pointer"
                  >
                    <Upload className="h-3 w-3 text-cyan-400" />
                    Upload (.txt/.eml/.html)
                  </button>
                  {(smsText || nlpResult) && (
                    <button
                      type="button"
                      onClick={handleClearMatterInput}
                      className="rounded-lg border border-slate-800 bg-slate-950 hover:text-white px-2.5 py-1 text-[11px] text-slate-400 transition cursor-pointer"
                    >
                      Clear
                    </button>
                  )}
                </div>
                <input
                  ref={matterFileInputRef}
                  type="file"
                  accept=".txt,.eml,.html,.htm,text/plain,text/html"
                  onChange={handleMatterFileUpload}
                  className="hidden"
                />
              </div>

              {uploadedMatterFileName && (
                <div className="flex items-center justify-between rounded-lg border border-cyan-500/25 bg-cyan-500/10 px-3 py-1.5 text-[11px] text-cyan-100">
                  <span>File loaded: {uploadedMatterFileName}</span>
                  <button
                    type="button"
                    onClick={() => setUploadedMatterFileName(null)}
                    className="text-cyan-300 hover:text-white cursor-pointer"
                  >
                    Dismiss
                  </button>
                </div>
              )}

              <textarea
                rows={8}
                value={smsText}
                onChange={(e) => setSmsText(e.target.value)}
                placeholder="Paste any URL, SMS, WhatsApp/Telegram offer, or email matter..."
                className="w-full rounded-xl border border-slate-700/90 bg-slate-950/85 px-3.5 py-3 text-sm text-slate-100 leading-relaxed placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
              />

              {liveExtractedUrls.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <span className="text-[11px] font-mono text-slate-400 mr-1">
                    Extracted URLs:
                  </span>
                  {liveExtractedUrls.map((u) => (
                    <span
                      key={u}
                      className="inline-flex items-center gap-1 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[11px] text-cyan-200 break-all"
                    >
                      <Globe2 className="h-3 w-3 shrink-0 text-cyan-400" />
                      {u}
                    </span>
                  ))}
                </div>
              )}

              <button
                onClick={() => void handleRunNlp()}
                disabled={nlpLoading || !smsText.trim()}
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-45 px-4 py-2.5 text-xs font-bold text-slate-950 transition cursor-pointer"
              >
                <ScanSearch className="h-4 w-4" />
                {nlpLoading ? 'Analyzing...' : 'Scan Matter & URLs'}
              </button>
            </div>

            {/* Right Column: Focused Result & Simple Retraining Actions */}
            <div className="lg:col-span-6 kavach-card rounded-2xl p-5 space-y-4">
              {nlpResult ? (
                <>
                  {(nlpResult.isFallback || nlpResult.backendError) && (
                    <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-200">
                      <span className="font-bold">Offline Fallback Active:</span>{' '}
                      {nlpResult.backendError ||
                        'FastAPI ML backend unreachable; showing local heuristic estimate rather than live scikit-learn inference.'}
                    </div>
                  )}

                  {/* Verdict, Scam Probability & Detected Trap Type */}
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3.5">
                    <div>
                      <div className="text-[11px] font-mono uppercase text-slate-400">
                        Detected Trap Type
                      </div>
                      <h3 className="text-base font-bold text-white mt-0.5">
                        {nlpResult.detectedCategory}
                      </h3>
                      <div className="font-mono text-[11px] text-amber-300 mt-0.5">
                        {nlpResult.detectedTrapType}
                      </div>
                    </div>

                    <div className="flex items-center gap-3">
                      <div className="text-right">
                        <div className="text-[10px] font-mono uppercase text-slate-400">
                          Scam Prob
                        </div>
                        <div className="font-mono text-xl font-extrabold text-white">
                          {nlpResult.scamProbability !== undefined
                            ? `${(nlpResult.scamProbability * 100).toFixed(1)}%`
                            : `${nlpResult.riskScore}%`}
                        </div>
                      </div>
                      <SeverityBadge verdict={nlpResult.verdict} size="md" />
                    </div>
                  </div>

                  {/* Extracted URLs Breakdown (Only when URLs exist) */}
                  {nlpResult.extractedUrlsBreakdown &&
                    nlpResult.extractedUrlsBreakdown.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-[11px] font-semibold text-slate-300">
                          Extracted URLs Breakdown
                        </div>
                        <div className="space-y-1.5">
                          {nlpResult.extractedUrlsBreakdown.map((item) => (
                            <div
                              key={item.url}
                              className="flex items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/80 px-3 py-2 text-xs"
                            >
                              <span className="font-mono text-cyan-200 truncate">
                                {item.url}
                              </span>
                              <div className="flex items-center gap-2 shrink-0">
                                <span className="font-mono font-bold text-white">
                                  {(item.scam_probability * 100).toFixed(1)}%
                                </span>
                                <span
                                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                                    item.verdict === 'SCAM_TRAP'
                                      ? 'border-red-500/40 bg-red-500/15 text-red-300'
                                      : item.verdict === 'SUSPICIOUS'
                                        ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                                        : item.verdict === 'UNKNOWN'
                                          ? 'border-sky-500/40 bg-sky-500/15 text-sky-200'
                                          : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                                  }`}
                                >
                                  {item.verdict}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                  {/* Concise Reality Check & Evidence-Grounded Breakdown */}
                  <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/5 px-3.5 py-2.5 space-y-2">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-cyan-300 font-bold">
                      Reality Check
                    </div>
                    <p className="text-xs text-slate-200 leading-relaxed">
                      {nlpResult.realityCheck || nlpResult.summary}
                    </p>

                    {nlpResult.highlightedPhrases &&
                      nlpResult.highlightedPhrases.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5 pt-1">
                          <span className="text-[10px] font-mono text-slate-400">
                            Matched Evidence:
                          </span>
                          {nlpResult.highlightedPhrases.map((phrase) => (
                            <span
                              key={phrase}
                              className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-200"
                            >
                              {phrase}
                            </span>
                          ))}
                        </div>
                      )}

                    {nlpResult.detectedEvidence &&
                      nlpResult.detectedEvidence.length > 0 && (
                        <div className="pt-1 border-t border-cyan-500/15 space-y-1">
                          <div className="text-[10px] font-mono uppercase text-emerald-300 font-semibold">
                            Detected Input Evidence
                          </div>
                          <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-slate-200">
                            {nlpResult.detectedEvidence.map((evItem, idx) => (
                              <li key={idx}>{evItem}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                    {nlpResult.evidenceItems &&
                      nlpResult.evidenceItems.length > 0 && (
                        <div className="pt-1 border-t border-cyan-500/15 space-y-1">
                          <div className="text-[10px] font-mono uppercase text-slate-400 font-semibold">
                            Structured Indicator Audit
                          </div>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                            {nlpResult.evidenceItems.map((it) => (
                              <div
                                key={it.indicator}
                                className="rounded-lg border border-slate-800 bg-slate-950/75 px-2.5 py-1.5 text-[10px]"
                              >
                                <div className="flex items-center justify-between gap-1 font-mono">
                                  <span className="text-slate-300 font-semibold truncate">
                                    {it.indicator}
                                  </span>
                                  <span
                                    className={
                                      it.status === 'DETECTED'
                                        ? 'text-red-300 font-bold'
                                        : it.status === 'UNKNOWN'
                                          ? 'text-sky-300 font-bold'
                                          : 'text-slate-500'
                                    }
                                  >
                                    {it.status}
                                  </span>
                                </div>
                                <div className="text-slate-400 truncate mt-0.5">
                                  {it.evidence}
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                    {nlpResult.generalRiskIndicators &&
                      nlpResult.generalRiskIndicators.length > 0 && (
                        <div className="pt-1 border-t border-cyan-500/15 space-y-1">
                          <div className="text-[10px] font-mono uppercase text-slate-400 font-semibold">
                            General Risk Indicators
                          </div>
                          <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-slate-300">
                            {nlpResult.generalRiskIndicators.map((indItem, idx) => (
                              <li key={idx}>{indItem}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                  </div>

                  {/* Simple Retraining Actions */}
                  <div className="pt-1 border-t border-slate-800/80 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold text-slate-300">
                        Feedback Training
                      </span>
                      {urlMatterStats && (
                        <span className="font-mono text-[11px] text-slate-400">
                          {urlMatterStats.total_samples} trained samples
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={urlMatterTrainBusy}
                        onClick={() => void handleTrainUrlMatter(1)}
                        className="rounded-xl border border-red-500/40 bg-red-500/15 hover:bg-red-500/25 disabled:opacity-50 px-3.5 py-2 text-xs font-bold text-red-200 transition cursor-pointer"
                      >
                        Mark &amp; Train as Scam
                      </button>
                      <button
                        type="button"
                        disabled={urlMatterTrainBusy}
                        onClick={() => void handleTrainUrlMatter(0)}
                        className="rounded-xl border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-50 px-3.5 py-2 text-xs font-bold text-emerald-200 transition cursor-pointer"
                      >
                        Mark &amp; Train as Safe
                      </button>
                    </div>
                    {urlMatterTrainNotice && (
                      <div className="text-[11px] font-mono text-cyan-200">
                        {urlMatterTrainNotice}
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <div className="py-20 text-center space-y-2">
                  <ScanSearch className="h-8 w-8 text-cyan-400/50 mx-auto" />
                  <p className="text-xs text-slate-400">
                    Paste a link/message or upload a text file to run ML classification.
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* On-Demand Model Training Proof Drawer / Modal */}
          {showTrainingProof && (
            <div
              className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
              role="dialog"
              aria-modal="true"
              aria-label="Model Training Proof"
            >
              <div className="kavach-card w-full max-w-3xl max-h-[85vh] overflow-y-auto rounded-2xl border-cyan-500/35 p-5 sm:p-6 space-y-5 shadow-2xl">
                <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-3">
                  <div>
                    <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400 font-bold">
                      Model Training Proof
                    </div>
                    <h3 className="text-base font-bold text-white mt-0.5">
                      Word/Char TF-IDF + Calibrated Logistic Regression
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowTrainingProof(false)}
                    className="rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 p-1.5 text-slate-300 hover:text-white transition cursor-pointer"
                    aria-label="Close Model Training Proof"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                {urlMatterStats ? (
                  <div className="grid grid-cols-2 sm:grid-cols-6 gap-2 font-mono text-xs">
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">Accuracy</div>
                      <div className="font-bold text-emerald-300">
                        {(urlMatterStats.accuracy * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">Precision</div>
                      <div className="font-bold text-cyan-300">
                        {(urlMatterStats.precision * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">Recall</div>
                      <div className="font-bold text-sky-300">
                        {(urlMatterStats.recall * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">F1 Score</div>
                      <div className="font-bold text-amber-300">
                        {(urlMatterStats.f1 * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">Total</div>
                      <div className="font-bold text-white">
                        {urlMatterStats.total_samples}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">User-Trained</div>
                      <div className="font-bold text-indigo-300">
                        {urlMatterStats.user_trained_samples}
                      </div>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-amber-300">
                    Start FastAPI backend to load live training metrics.
                  </p>
                )}

                {urlMatterStats?.top_learned_features && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3 space-y-1.5">
                      <div className="text-[10px] font-mono uppercase text-red-300">
                        Top Learned Scam Signals
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {urlMatterStats.top_learned_features.scam_tokens.map(
                          (t) => (
                            <span
                              key={t.token}
                              className="rounded border border-red-500/35 bg-red-500/10 px-2 py-0.5 font-mono text-[10px] text-red-200"
                            >
                              {t.token} (+{t.weight})
                            </span>
                          )
                        )}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3 space-y-1.5">
                      <div className="text-[10px] font-mono uppercase text-emerald-300">
                        Top Learned Safe Signals
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {urlMatterStats.top_learned_features.safe_tokens.map(
                          (t) => (
                            <span
                              key={t.token}
                              className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-200"
                            >
                              {t.token} (-{t.weight})
                            </span>
                          )
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {urlMatterStats?.recent_trained_samples &&
                  urlMatterStats.recent_trained_samples.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-bold text-white">
                        Recent Trained Samples
                      </div>
                      <div className="space-y-1.5 max-h-52 overflow-y-auto pr-1">
                        {urlMatterStats.recent_trained_samples.map((s, idx) => (
                          <div
                            key={`${s.trap_type}-${idx}`}
                            className="rounded-xl border border-slate-800 bg-slate-950/80 px-3 py-2 space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2 text-[10px] font-mono">
                              <span
                                className={
                                  s.label === 1
                                    ? 'font-bold text-red-300'
                                    : 'font-bold text-emerald-300'
                                }
                              >
                                {s.label === 1 ? 'SCAM' : 'SAFE'} • {s.trap_type}
                              </span>
                              <span className="text-slate-400">
                                {s.source === 'user_feedback'
                                  ? 'User-Trained'
                                  : 'Dataset Seed'}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-300 line-clamp-2">
                              {s.text}
                            </p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB B: VOICE GUARD & MULTILINGUAL CALL ML */}
      {activeTab === 'voice' && (
        <div className="space-y-4">
          {/* Compact Header Bar + On-Demand Model Training Proof Trigger */}
          <div className="kavach-card rounded-2xl border-cyan-500/20 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-rose-500/15 border border-rose-400/35 text-rose-300 shrink-0">
                <Mic className="h-4 w-4" />
              </div>
              <h2 className="text-sm font-bold text-white">
                Voice Guard • Multilingual Call Authenticity ML
              </h2>
            </div>

            <button
              type="button"
              onClick={() => setShowCallTrainingProof(true)}
              className="inline-flex items-center gap-2 rounded-xl border border-cyan-400/35 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-1.5 font-mono text-[11px] font-semibold text-cyan-200 transition cursor-pointer"
            >
              <BrainCircuit className="h-3.5 w-3.5 text-cyan-300" />
              <span>Model Training Proof</span>
              {callMlStats && (
                <span className="text-slate-300">
                  • {(callMlStats.accuracy * 100).toFixed(1)}% Acc •{' '}
                  {(callMlStats.f1 * 100).toFixed(1)}% F1 •{' '}
                  {callMlStats.total_samples} Samples
                </span>
              )}
            </button>
          </div>

          {/* Clean Two-Column Layout */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Left Column: Clean .mp4 / Audio Uploader + Optional Call Matter Input */}
            <div className="lg:col-span-6 kavach-card rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-300">
                  Call Recording (.mp4 / Audio) or Call Matter
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => voiceFileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:border-cyan-400/50 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition cursor-pointer"
                  >
                    <Upload className="h-3 w-3 text-cyan-400" />
                    Upload .mp4 / Audio
                  </button>
                  {(voiceFileObj || voiceTranscript || voiceResult) && (
                    <button
                      type="button"
                      onClick={clearVoiceInput}
                      className="rounded-lg border border-slate-800 bg-slate-950 hover:text-white px-2.5 py-1 text-[11px] text-slate-400 transition cursor-pointer"
                    >
                      Clear
                    </button>
                  )}
                </div>
                <input
                  ref={voiceFileInputRef}
                  type="file"
                  accept="audio/*,video/*,.mp3,.wav,.m4a,.ogg,.webm,.mp4"
                  onChange={handleVoiceFileChange}
                  className="sr-only"
                />
              </div>

              <div
                onDragOver={(e) => e.preventDefault()}
                onDrop={handleVoiceDrop}
                onClick={() => voiceFileInputRef.current?.click()}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    voiceFileInputRef.current?.click();
                  }
                }}
                className="flex flex-col items-center justify-center rounded-xl border border-dashed border-sky-400/25 bg-slate-950/60 hover:border-cyan-400/50 p-4 text-center cursor-pointer transition"
              >
                <Upload className="h-5 w-5 text-cyan-400 mb-1" />
                <span className="text-xs font-medium text-slate-200">
                  Drop `.mp4`, `.mp3`, `.wav`, or `.m4a` call file, or click to upload
                </span>
                <span className="mt-1 font-mono text-[10px] text-slate-400">
                  Auto-detects English, Telugu, Hindi &amp; mixed speech
                </span>
              </div>

              {voiceFileObj && (
                <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="truncate font-semibold text-white">
                      {voiceFileObj.name}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 shrink-0">
                      {voiceFileObj.size >= 1024 * 1024
                        ? `${(voiceFileObj.size / (1024 * 1024)).toFixed(2)} MB`
                        : `${Math.max(1, Math.round(voiceFileObj.size / 1024))} KB`}
                    </span>
                  </div>
                  {voiceAudioPreviewUrl &&
                    (voiceFileObj.type.startsWith('video/') ||
                    voiceFileObj.name.toLowerCase().endsWith('.mp4') ? (
                      <video
                        controls
                        src={voiceAudioPreviewUrl}
                        className="w-full max-h-48 rounded-lg bg-slate-950 border border-slate-800"
                      />
                    ) : (
                      <audio
                        controls
                        src={voiceAudioPreviewUrl}
                        className="w-full h-9"
                      />
                    ))}
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                  Optional Call Matter (Paste or Edit Extracted Speech)
                </label>
                <textarea
                  rows={5}
                  value={voiceTranscript}
                  onChange={(e) => setVoiceTranscript(e.target.value)}
                  placeholder="Optional: paste or edit spoken call words in English, Telugu, Hindi, or Teluglish..."
                  className="w-full rounded-xl border border-slate-700/90 bg-slate-950/85 px-3.5 py-2.5 text-sm text-slate-100 leading-relaxed placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>

              <button
                onClick={() =>
                  void handleRunVoice(
                    voiceFileName || 'Live_Call_Transcript.txt',
                    voiceTranscript,
                    voiceFileObj
                  )
                }
                disabled={voiceLoading || (!voiceTranscript.trim() && !voiceFileObj)}
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-45 px-4 py-2.5 text-xs font-bold text-slate-950 transition cursor-pointer"
              >
                <AudioLines className="h-4 w-4" />
                {voiceLoading
                  ? 'Transcribing call audio & analyzing matter...'
                  : 'Analyze Call'}
              </button>
            </div>

            {/* Right Column: Structured Call Analysis Cards */}
            <div className="lg:col-span-6 kavach-card rounded-2xl p-5 space-y-4">
              {voiceLoading ? (
                <div className="py-16 text-center space-y-3">
                  <AudioLines className="h-9 w-9 text-cyan-400 animate-pulse mx-auto" />
                  <p className="text-sm font-semibold text-white">
                    Transcribing call audio &amp; analyzing matter...
                  </p>
                  <p className="text-xs text-slate-400 max-w-sm mx-auto">
                    Extracting mono 16kHz audio and running multilingual speech-to-text + ML verdict scoring. Longer recordings may take up to a minute.
                  </p>
                </div>
              ) : voiceResult ? (
                <>
                  {/* Clear backend error banner if API request failed */}
                  {voiceResult.backendError && (
                    <div className="rounded-xl border border-red-500/40 bg-red-500/15 px-3.5 py-2.5 text-xs text-red-200 leading-relaxed">
                      <strong className="text-red-300">API Error: </strong>
                      {voiceResult.backendError}
                    </div>
                  )}

                  {/* 1. Extracted & Editable Call Matter */}
                  <div className="rounded-xl border border-slate-800 bg-slate-950/85 p-3.5 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-mono uppercase tracking-wider text-cyan-300 font-bold">
                        Call Matter
                      </span>
                      <div className="flex items-center gap-2">
                        {voiceResult.transcriptionEngine &&
                          voiceResult.transcriptionEngine !== 'none' && (
                            <span className="rounded bg-slate-900 border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                              {voiceResult.transcriptionEngine}
                            </span>
                          )}
                        {voiceResult.detectedLanguage && (
                          <span className="rounded bg-slate-900 border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200 uppercase">
                            {voiceResult.detectedLanguage}
                          </span>
                        )}
                        <button
                          type="button"
                          disabled={
                            reanalyzingMatter || !editableCallMatter.trim()
                          }
                          onClick={() => void handleReanalyzeCallMatter()}
                          className="rounded-lg border border-cyan-400/40 bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-45 px-2.5 py-1 text-[11px] font-semibold text-cyan-200 transition cursor-pointer"
                        >
                          {reanalyzingMatter
                            ? 'Re-Analyzing...'
                            : 'Re-Analyze Matter'}
                        </button>
                      </div>
                    </div>
                    <textarea
                      rows={4}
                      value={editableCallMatter}
                      onChange={(e) => setEditableCallMatter(e.target.value)}
                      placeholder={
                        voiceResult.callMatter ||
                        'No speech matter detected in media — paste or edit call matter here to analyze...'
                      }
                      className="w-full rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-2 text-xs sm:text-[13px] text-slate-100 leading-relaxed placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                    />
                    {voiceResult.transcriptionNote &&
                      (!voiceResult.speechDetected ||
                        voiceResult.asrStatus === 'gemini-api-key-missing' ||
                        voiceResult.asrStatus === 'gemini-api-error') && (
                        <p className="text-[11px] text-amber-300/90 leading-relaxed">
                          {voiceResult.transcriptionNote}
                        </p>
                      )}
                  </div>

                  {/* 2. Final Verdict, 3-Stage Progression & Signals */}
                  <div className="space-y-3.5 border-b border-slate-800 pb-4">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <div className="text-[11px] font-mono uppercase text-slate-400">
                          Final Verdict
                        </div>
                        <h3 className="text-lg font-extrabold text-white mt-0.5">
                          {voiceResult.mlVerdict === 'UNABLE_TO_VERIFY' ||
                          voiceResult.verdict === 'UNVERIFIED'
                            ? 'UNABLE TO VERIFY'
                            : voiceResult.mlVerdict === 'NEEDS_CONTEXT' ||
                                voiceResult.verdict === 'NEEDS_CONTEXT'
                              ? 'NEEDS CONTEXT'
                              : voiceResult.mlVerdict === 'FAKE_CALL' ||
                                  voiceResult.mlVerdict === 'FAKE_SCAM'
                                ? 'FAKE CALL'
                                : voiceResult.mlVerdict === 'SUSPICIOUS'
                                  ? 'SUSPICIOUS CALL'
                                  : 'REAL CALL'}
                        </h3>
                        <div className="flex flex-wrap items-center gap-2 mt-1">
                          {voiceResult.callCategory && (
                            <span
                              className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                                voiceResult.mlVerdict === 'REAL_CALL'
                                  ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
                                  : voiceResult.mlVerdict === 'NEEDS_CONTEXT'
                                    ? 'border-sky-500/35 bg-sky-500/10 text-sky-200'
                                    : voiceResult.mlVerdict === 'SUSPICIOUS'
                                      ? 'border-amber-500/35 bg-amber-500/10 text-amber-200'
                                      : voiceResult.mlVerdict === 'UNABLE_TO_VERIFY'
                                        ? 'border-slate-700 bg-slate-900 text-slate-300'
                                        : 'border-red-500/35 bg-red-500/10 text-red-200'
                              }`}
                            >
                              {voiceResult.callCategory}
                            </span>
                          )}
                          {voiceResult.detectedTrapType && (
                            <span className="font-mono text-[10px] text-slate-400">
                              {voiceResult.detectedTrapType}
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center gap-3">
                        {voiceResult.mlFakeProbability !== undefined &&
                          voiceResult.mlFakeProbability !== null && (
                            <div className="text-right">
                              <div className="text-[10px] font-mono uppercase text-slate-400">
                                Fake Prob
                              </div>
                              <div className="font-mono text-xl font-extrabold text-white">
                                {(voiceResult.mlFakeProbability * 100).toFixed(1)}%
                              </div>
                            </div>
                          )}
                        <SeverityBadge verdict={voiceResult.verdict} size="md" />
                      </div>
                    </div>

                    {/* 3-Stage Call Progression Timeline */}
                    {voiceResult.callProgression &&
                      voiceResult.callProgression.length > 0 && (
                        <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3 space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-300 font-bold">
                              3-Stage Call Progression Timeline
                            </span>
                            <span className="text-[10px] font-mono text-slate-400">
                              Opening → Discussion → Escalation
                            </span>
                          </div>
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                            {voiceResult.callProgression.map((step, idx) => {
                              const isSafe = step.status === 'safe';
                              const isDanger = step.status === 'danger';
                              const isUnknown = step.status === 'unknown';
                              const borderStyle = isSafe
                                ? 'border-emerald-500/35 bg-emerald-500/5'
                                : isDanger
                                  ? 'border-red-500/40 bg-red-500/10'
                                  : isUnknown
                                    ? 'border-sky-500/35 bg-sky-500/5'
                                    : 'border-amber-500/40 bg-amber-500/10';
                              const pillStyle = isSafe
                                ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/35'
                                : isDanger
                                  ? 'bg-red-500/20 text-red-300 border-red-500/35'
                                  : isUnknown
                                    ? 'bg-sky-500/20 text-sky-300 border-sky-500/35'
                                    : 'bg-amber-500/20 text-amber-300 border-amber-500/35';
                              const dotStyle = isSafe
                                ? 'bg-emerald-400'
                                : isDanger
                                  ? 'bg-red-400'
                                  : isUnknown
                                    ? 'bg-sky-400'
                                    : 'bg-amber-400';

                              return (
                                <div
                                  key={`${step.stage}-${idx}`}
                                  className={`relative rounded-xl border p-2.5 space-y-1.5 ${borderStyle}`}
                                >
                                  <div className="flex items-center justify-between gap-1.5">
                                    <div className="flex items-center gap-1.5 min-w-0">
                                      <span
                                        className={`h-2 w-2 rounded-full shrink-0 ${dotStyle}`}
                                      />
                                      <span className="text-[11px] font-bold text-white truncate">
                                        {idx + 1}. {step.stage}
                                      </span>
                                    </div>
                                    <span
                                      className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase shrink-0 ${pillStyle}`}
                                    >
                                      {step.status}
                                    </span>
                                  </div>
                                  <p className="text-[11px] text-slate-300 leading-relaxed">
                                    {step.detail}
                                  </p>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      )}

                    {/* Authentic Signals (for REAL_CALL) vs Why Fake / Risk Reasons */}
                    {voiceResult.mlVerdict === 'REAL_CALL' &&
                    voiceResult.authenticSignals &&
                    voiceResult.authenticSignals.length > 0 ? (
                      <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3 space-y-1.5">
                        <div className="text-[10px] font-mono uppercase tracking-wider text-emerald-300 font-bold">
                          Authentic Signals Detected
                        </div>
                        <ul className="space-y-1 text-xs text-emerald-100 leading-relaxed">
                          {voiceResult.authenticSignals.map((sig, idx) => (
                            <li key={idx} className="flex items-start gap-2">
                              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0 mt-0.5" />
                              <span>{sig}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : (
                      voiceResult.whyFake &&
                      voiceResult.whyFake.length > 0 && (
                        <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-3 space-y-1.5">
                          <div className="text-[10px] font-mono uppercase tracking-wider text-cyan-300 font-bold">
                            {voiceResult.mlVerdict === 'REAL_CALL'
                              ? 'Authenticity Reason Breakdown'
                              : 'Why Fake / Risk Reasons'}
                          </div>
                          <ul className="space-y-1 text-xs text-slate-200 leading-relaxed">
                            {voiceResult.whyFake.map((reason, idx) => (
                              <li key={idx}>• {reason}</li>
                            ))}
                          </ul>
                        </div>
                      )
                    )}
                  </div>

                  {/* 3. On-Demand Trap-Check Questions ("Safe vs. Scammer Reply" Guide — Collapsed by Default) */}
                  {((voiceResult.trapCheckQuestions &&
                    voiceResult.trapCheckQuestions.length > 0) ||
                    (voiceResult.questionsToAsk &&
                      voiceResult.questionsToAsk.length > 0)) && (
                    <div className="space-y-2">
                      <button
                        type="button"
                        onClick={() => setShowCallQuestions((v) => !v)}
                        className="inline-flex items-center gap-2 rounded-xl border border-sky-400/35 bg-sky-500/10 hover:bg-sky-500/20 px-3.5 py-2 text-xs font-semibold text-sky-200 transition cursor-pointer"
                      >
                        <HelpCircle className="h-3.5 w-3.5 text-sky-300" />
                        {showCallQuestions
                          ? 'Hide Trap-Check Questions'
                          : 'Generate Trap-Check Questions'}
                      </button>

                      {showCallQuestions && (
                        <div className="rounded-xl border border-sky-400/25 bg-slate-950/85 p-3.5 space-y-3">
                          <div className="text-[10px] font-mono uppercase tracking-wider text-sky-300 font-bold">
                            Context-Specific Trap-Check Guide (Safe vs. Scammer Reply)
                          </div>
                          {voiceResult.trapCheckQuestions &&
                          voiceResult.trapCheckQuestions.length > 0 ? (
                            <div className="space-y-2.5">
                              {voiceResult.trapCheckQuestions.map((item, idx) => (
                                <div
                                  key={idx}
                                  className="rounded-xl border border-slate-800 bg-slate-900/75 p-3 space-y-2"
                                >
                                  <div className="flex items-start gap-2 text-xs font-semibold text-white leading-relaxed">
                                    <span className="font-mono text-[11px] font-bold text-sky-400 shrink-0">
                                      Q{idx + 1}.
                                    </span>
                                    <span>{item.question}</span>
                                  </div>
                                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                    <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 px-2.5 py-2 space-y-0.5">
                                      <div className="text-[10px] font-mono uppercase font-bold text-emerald-300">
                                        Genuine Caller Will Say
                                      </div>
                                      <p className="text-[11px] text-emerald-100/90 leading-relaxed">
                                        {item.safeReply}
                                      </p>
                                    </div>
                                    <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-2 space-y-0.5">
                                      <div className="text-[10px] font-mono uppercase font-bold text-red-300">
                                        Scammer Red-Flag Reply
                                      </div>
                                      <p className="text-[11px] text-red-100/90 leading-relaxed">
                                        {item.scammerReply}
                                      </p>
                                    </div>
                                  </div>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <ul className="space-y-1.5">
                              {(voiceResult.questionsToAsk || []).map((q, idx) => (
                                <li
                                  key={idx}
                                  className="flex items-start gap-2 text-xs text-slate-200 leading-relaxed"
                                >
                                  <span className="font-mono text-[11px] font-bold text-sky-400 shrink-0">
                                    Q{idx + 1}.
                                  </span>
                                  <span>{q}</span>
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {/* 4. End-of-Call Action */}
                  {(() => {
                    const cleanActions = (voiceResult.endOfCallActions || [])
                      .map((act) => act.trim())
                      .filter((act) => act.length > 0);
                    return cleanActions.length > 0 ? (
                      <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3.5 space-y-1.5">
                        <div className="text-[10px] font-mono uppercase tracking-wider text-emerald-300 font-bold">
                          What to Do at the End of the Call
                        </div>
                        <ul className="space-y-1 text-xs text-emerald-100 leading-relaxed">
                          {cleanActions.map((act, idx) => (
                            <li key={idx} className="flex items-start gap-2">
                              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0 mt-0.5" />
                              <span>{act}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null;
                  })()}

                  {/* 5. Live Model Training Controls */}
                  <div className="pt-2 border-t border-slate-800/80 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold text-slate-300">
                        Live Model Training
                      </span>
                      {callMlStats && (
                        <span className="font-mono text-[11px] text-slate-400">
                          {callMlStats.total_samples} trained calls
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={mlTrainingBusy}
                        onClick={() => void handleTrainCallModel(1)}
                        className="rounded-xl border border-red-500/40 bg-red-500/15 hover:bg-red-500/25 disabled:opacity-50 px-3.5 py-2 text-xs font-bold text-red-200 transition cursor-pointer"
                      >
                        Mark &amp; Train as Fake Call
                      </button>
                      <button
                        type="button"
                        disabled={mlTrainingBusy}
                        onClick={() => void handleTrainCallModel(0)}
                        className="rounded-xl border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-50 px-3.5 py-2 text-xs font-bold text-emerald-200 transition cursor-pointer"
                      >
                        Mark &amp; Train as Real Call
                      </button>
                    </div>
                    {mlTrainNotice && (
                      <div className="text-[11px] font-mono text-cyan-200">
                        {mlTrainNotice}
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <div className="py-20 text-center space-y-2">
                  <AudioLines className="h-8 w-8 text-cyan-400/50 mx-auto" />
                  <p className="text-xs text-slate-400">
                    Upload an `.mp4`/audio recording or paste call matter to verify Fake vs. Real Call.
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* On-Demand Call Model Training Proof Modal */}
          {showCallTrainingProof && (
            <div
              className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
              role="dialog"
              aria-modal="true"
              aria-label="Voice Call Model Training Proof"
            >
              <div className="kavach-card w-full max-w-3xl max-h-[85vh] overflow-y-auto rounded-2xl border-cyan-500/35 p-5 sm:p-6 space-y-5 shadow-2xl">
                <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-3">
                  <div>
                    <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400 font-bold">
                      Model Training Proof • Voice Guard
                    </div>
                    <h3 className="text-base font-bold text-white mt-0.5">
                      Word/Char TF-IDF + Calibrated Logistic Regression
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowCallTrainingProof(false)}
                    className="rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 p-1.5 text-slate-300 hover:text-white transition cursor-pointer"
                    aria-label="Close Call Model Training Proof"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                {callMlStats ? (
                  <div className="grid grid-cols-2 sm:grid-cols-6 gap-2 font-mono text-xs">
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">Accuracy</div>
                      <div className="font-bold text-emerald-300">
                        {(callMlStats.accuracy * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">Precision</div>
                      <div className="font-bold text-cyan-300">
                        {(callMlStats.precision * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">Recall</div>
                      <div className="font-bold text-sky-300">
                        {(callMlStats.recall * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">F1 Score</div>
                      <div className="font-bold text-amber-300">
                        {(callMlStats.f1 * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">Total</div>
                      <div className="font-bold text-white">
                        {callMlStats.total_samples}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-2.5">
                      <div className="text-[10px] text-slate-400">User-Trained</div>
                      <div className="font-bold text-indigo-300">
                        {callMlStats.user_trained_samples}
                      </div>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-amber-300">
                    Start FastAPI backend to load live call training metrics.
                  </p>
                )}

                {callMlStats?.top_learned_features && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3 space-y-1.5">
                      <div className="text-[10px] font-mono uppercase text-red-300">
                        Top Learned Fake Call Signals
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {callMlStats.top_learned_features.fake_tokens.map((t) => (
                          <span
                            key={t.token}
                            className="rounded border border-red-500/35 bg-red-500/10 px-2 py-0.5 font-mono text-[10px] text-red-200"
                          >
                            {t.token} (+{t.weight})
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3 space-y-1.5">
                      <div className="text-[10px] font-mono uppercase text-emerald-300">
                        Top Learned Real Call Signals
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {callMlStats.top_learned_features.real_tokens.map((t) => (
                          <span
                            key={t.token}
                            className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-200"
                          >
                            {t.token} (-{t.weight})
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                )}

                {callMlStats?.recent_trained_samples &&
                  callMlStats.recent_trained_samples.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-bold text-white">
                        Recent Trained Call Samples
                      </div>
                      <div className="space-y-1.5 max-h-52 overflow-y-auto pr-1">
                        {callMlStats.recent_trained_samples.map((s, idx) => (
                          <div
                            key={`${s.trap_type}-${idx}`}
                            className="rounded-xl border border-slate-800 bg-slate-950/80 px-3 py-2 space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2 text-[10px] font-mono">
                              <span
                                className={
                                  s.label === 1
                                    ? 'font-bold text-red-300'
                                    : 'font-bold text-emerald-300'
                                }
                              >
                                {s.label === 1 ? 'FAKE CALL' : 'REAL CALL'} •{' '}
                                {s.trap_type}
                              </span>
                              <span className="text-slate-400">
                                {s.source === 'user_feedback'
                                  ? 'User-Trained'
                                  : 'Dataset Seed'}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-300 line-clamp-2">
                              {s.text}
                            </p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB C: VISUAL & QR SHIELD (SCAM POSTS, SCREENSHOTS OCR & QR SCANNER) */}
      {activeTab === 'vision' && (
        <div className="space-y-4">
          {/* Compact Header */}
          <div className="kavach-card rounded-2xl border-cyan-500/20 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-amber-500/15 border border-amber-400/35 text-amber-300 shrink-0">
                <QrCode className="h-4 w-4" />
              </div>
              <h2 className="text-sm font-bold text-white">
                Visual &amp; QR Shield • Scam Posts, Screenshots OCR &amp; QR Risk Scanner
              </h2>
            </div>

            {urlMatterStats && (
              <span className="font-mono text-[11px] text-cyan-200">
                {(urlMatterStats.accuracy * 100).toFixed(1)}% Acc •{' '}
                {urlMatterStats.total_samples} Trained Samples
              </span>
            )}
          </div>

          {/* Clean Two-Column Layout */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Left Column: Simple Image Uploader & Scan Image Button */}
            <div className="lg:col-span-5 kavach-card rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-300">
                  Screenshot, Scam Post, or QR Image
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => visionFileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:border-cyan-400/50 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition cursor-pointer"
                  >
                    <Upload className="h-3 w-3 text-cyan-400" />
                    Choose Image
                  </button>
                  {(uploadedFileObj || visionResult) && (
                    <button
                      type="button"
                      onClick={clearVisionInput}
                      className="rounded-lg border border-slate-800 bg-slate-950 hover:text-white px-2.5 py-1 text-[11px] text-slate-400 transition cursor-pointer"
                    >
                      Clear
                    </button>
                  )}
                </div>
                <input
                  ref={visionFileInputRef}
                  type="file"
                  accept=".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp"
                  onChange={handleVisionFileUpload}
                  className="sr-only"
                />
              </div>

              <div
                onDragOver={(e) => e.preventDefault()}
                onDrop={handleVisionDrop}
                onClick={() => visionFileInputRef.current?.click()}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    visionFileInputRef.current?.click();
                  }
                }}
                className="flex flex-col items-center justify-center rounded-xl border border-dashed border-sky-400/25 bg-slate-950/60 hover:border-cyan-400/50 p-5 text-center cursor-pointer transition"
              >
                <Camera className="h-6 w-6 text-cyan-400 mb-1.5" />
                <span className="text-xs font-medium text-slate-200">
                  Drop `.png`, `.jpg`, `.jpeg`, or `.webp` image, or click to select
                </span>
                <span className="mt-1 font-mono text-[10px] text-slate-400">
                  Fast OpenCV QR decoder + bounded local OCR + ML verdict
                </span>
              </div>

              {uploadedFileObj && (
                <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 p-3 space-y-2.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="truncate font-semibold text-white">
                      {uploadedFileObj.name}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 shrink-0">
                      {uploadedFileObj.size >= 1024 * 1024
                        ? `${(uploadedFileObj.size / (1024 * 1024)).toFixed(2)} MB`
                        : `${Math.max(1, Math.round(uploadedFileObj.size / 1024))} KB`}
                    </span>
                  </div>
                  {uploadedImgUrl && (
                    <div className="rounded-lg overflow-hidden bg-slate-950 border border-slate-800 flex items-center justify-center p-2">
                      <img
                        src={uploadedImgUrl}
                        alt="Uploaded screenshot or QR preview"
                        className="max-h-56 w-auto object-contain rounded"
                      />
                    </div>
                  )}
                </div>
              )}

              <button
                type="button"
                onClick={() => void handleRunVision()}
                disabled={visionLoading || !uploadedFileObj}
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-45 px-4 py-2.5 text-xs font-bold text-slate-950 transition cursor-pointer"
              >
                <ScanSearch className="h-4 w-4" />
                {visionLoading ? 'Scanning QR & Image...' : 'Scan Image'}
              </button>
            </div>

            {/* Right Column: Decoded QR / Extracted Text + Verdict & Reason + Train */}
            <div className="lg:col-span-7 kavach-card rounded-2xl p-5 space-y-4">
              {visionLoading ? (
                <div className="py-16 text-center space-y-2.5">
                  <QrCode className="h-9 w-9 text-cyan-400 animate-pulse mx-auto" />
                  <p className="text-sm font-semibold text-white">
                    Decoding QR codes &amp; inspecting screenshot text...
                  </p>
                  <p className="text-xs text-slate-400">
                    Fast non-blocking OpenCV QR check + bounded OCR + URL-Matter ML scoring.
                  </p>
                </div>
              ) : visionResult ? (
                <>
                  {visionResult.backendError && (
                    <div className="rounded-xl border border-red-500/40 bg-red-500/15 px-3.5 py-2.5 text-xs text-red-200 leading-relaxed">
                      <strong className="text-red-300">API Error: </strong>
                      {visionResult.backendError}
                    </div>
                  )}

                  {/* 1. Verdict & Reason */}
                  <div className="space-y-3 border-b border-slate-800 pb-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <div className="text-[11px] font-mono uppercase text-slate-400">
                          Verdict &amp; Reason
                        </div>
                        <h3 className="text-lg font-extrabold text-white mt-0.5">
                          {visionResult.verdict === 'NEEDS_CONTEXT' ||
                          visionResult.mlVerdict === 'LOW_CONFIDENCE'
                            ? 'NEEDS_CONTEXT / LOW_CONFIDENCE'
                            : visionResult.verdict}
                        </h3>
                        {visionResult.detectedTrapType && (
                          <div className="font-mono text-[11px] text-amber-300 mt-0.5">
                            {visionResult.detectedTrapType}
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-3">
                        {visionResult.confidence !== undefined && (
                          <div className="text-right">
                            <div className="text-[10px] font-mono uppercase text-slate-400">
                              Confidence
                            </div>
                            <div className="font-mono text-sm font-bold text-cyan-200">
                              {(visionResult.confidence * 100).toFixed(0)}%
                            </div>
                          </div>
                        )}
                        <div className="text-right">
                          <div className="text-[10px] font-mono uppercase text-slate-400">
                            Risk Score
                          </div>
                          <div className="font-mono text-xl font-extrabold text-white">
                            {visionResult.riskScore}/100
                          </div>
                        </div>
                        <SeverityBadge verdict={visionResult.verdict} size="md" />
                      </div>
                    </div>

                    {visionResult.reasons.length > 0 && (
                      <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-3 space-y-1.5">
                        <div className="text-[10px] font-mono uppercase tracking-wider text-cyan-300 font-bold">
                          Reasons
                        </div>
                        <ul className="space-y-1 text-xs text-slate-200 leading-relaxed">
                          {visionResult.reasons.map((reason, idx) => (
                            <li key={idx}>• {reason}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Expandable Evidence Breakdown (QR, URL, OCR, Forensics, Verdict Rationale) */}
                    {(visionResult.verdictExplanation ||
                      visionResult.qrEvidence ||
                      visionResult.ocrEvidence ||
                      visionResult.imageForensics) && (
                      <div className="rounded-xl border border-slate-800 bg-slate-950/75 overflow-hidden">
                        <button
                          type="button"
                          onClick={() =>
                            setShowVisualEvidenceBreakdown((prev) => !prev)
                          }
                          className="w-full flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-left hover:bg-slate-900/60 transition cursor-pointer"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-[11px] font-mono uppercase tracking-wider font-bold text-cyan-300">
                              Evidence Breakdown
                            </span>
                            {visionResult.ocrStatus && (
                              <span
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                                  visionResult.ocrStatus === 'SUCCESS'
                                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                                    : 'border-amber-500/35 bg-amber-500/10 text-amber-300'
                                }`}
                              >
                                OCR: {visionResult.ocrStatus}
                              </span>
                            )}
                            {visionResult.qrEvidence && (
                              <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                QR: {visionResult.qrEvidence.qr_detection_status} (
                                {visionResult.qrEvidence.decoded_count ??
                                  visionResult.qrEvidence.qr_count}
                                /
                                {visionResult.qrEvidence.total_detected_count ??
                                  visionResult.qrEvidence.qr_count}
                                )
                              </span>
                            )}
                            {visionResult.imageForensics?.sha256_hash && (
                              <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                                SHA-256: {visionResult.imageForensics.sha256_hash.slice(0, 10)}…
                              </span>
                            )}
                          </div>
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-cyan-200">
                            {showVisualEvidenceBreakdown ? (
                              <>
                                Hide
                                <ChevronUp className="h-3.5 w-3.5" />
                              </>
                            ) : (
                              <>
                                Inspect Audit
                                <ChevronDown className="h-3.5 w-3.5" />
                              </>
                            )}
                          </span>
                        </button>

                        {showVisualEvidenceBreakdown && (
                          <div className="border-t border-slate-800/80 p-3.5 space-y-3 text-xs">
                            {/* ML Classification vs Verification Result (Kept Strictly Separate) */}
                            {(visionResult.mlClassification ||
                              visionResult.verificationResult) && (
                              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                {visionResult.mlClassification && (
                                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5 space-y-1 text-[11px]">
                                    <div className="text-[10px] font-mono uppercase text-cyan-300 font-bold">
                                      ML Classification
                                    </div>
                                    <div className="font-mono text-white font-semibold">
                                      {visionResult.mlClassification.ml_verdict} (Scam Prob:{' '}
                                      {(
                                        visionResult.mlClassification
                                          .scam_probability * 100
                                      ).toFixed(1)}
                                      %)
                                    </div>
                                    {visionResult.mlClassification.model_version && (
                                      <div className="text-[10px] text-cyan-200/80 font-mono">
                                        Model: {visionResult.mlClassification.model_version}
                                        {visionResult.mlClassification.updated_model_used
                                          ? ' • active'
                                          : ''}
                                      </div>
                                    )}
                                    {visionResult.mlClassification
                                      .training_sample_similarity !== null && (
                                      <div className="text-[10px] text-amber-200 font-mono">
                                        Training Match:{' '}
                                        {
                                          visionResult.mlClassification
                                            .training_sample_label
                                        }{' '}
                                        •{' '}
                                        {(
                                          visionResult.mlClassification
                                            .training_sample_similarity * 100
                                        ).toFixed(1)}
                                        % similarity (not authenticity proof)
                                      </div>
                                    )}
                                  </div>
                                )}
                                {visionResult.verificationResult && (
                                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5 space-y-1 text-[11px]">
                                    <div className="text-[10px] font-mono uppercase text-indigo-300 font-bold">
                                      Verification Result
                                    </div>
                                    <div className="font-mono text-white font-semibold">
                                      {visionResult.verificationResult
                                        .official_source_verified
                                        ? 'OFFICIAL SOURCE VERIFIED'
                                        : 'UNVERIFIED SOURCE'}{' '}
                                      •{' '}
                                      {
                                        visionResult.verificationResult
                                          .claim_support_status
                                      }
                                    </div>
                                    {visionResult.verificationResult.limitation && (
                                      <div className="text-[10px] text-amber-200">
                                        {
                                          visionResult.verificationResult
                                            .limitation
                                        }
                                      </div>
                                    )}
                                  </div>
                                )}
                              </div>
                            )}

                            {/* Verdict Rationale & Missing Information */}
                            {visionResult.verdictExplanation && (
                              <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5 space-y-1.5">
                                <div className="text-[10px] font-mono uppercase text-cyan-300 font-bold">
                                  Why Verdict Was Assigned
                                </div>
                                <p className="text-[11px] text-slate-200 leading-relaxed">
                                  {visionResult.verdictExplanation.why_selected}
                                </p>
                                {visionResult.verdictExplanation.missing_information
                                  .length > 0 && (
                                  <div className="pt-1 border-t border-slate-800 space-y-1">
                                    <div className="text-[10px] font-mono uppercase text-amber-300">
                                      Verification Limitations / Missing Information
                                    </div>
                                    <ul className="space-y-0.5 text-[11px] text-amber-200/90">
                                      {visionResult.verdictExplanation.missing_information.map(
                                        (m, idx) => (
                                          <li key={idx}>• {m}</li>
                                        )
                                      )}
                                    </ul>
                                  </div>
                                )}
                              </div>
                            )}

                            {/* Structured Evidence Matrix (DETECTED / NOT_DETECTED / UNKNOWN) */}
                            {visionResult.evidenceItems &&
                              visionResult.evidenceItems.length > 0 && (
                                <div className="space-y-1.5">
                                  <div className="text-[10px] font-mono uppercase text-slate-400 font-bold">
                                    Structured Signal Matrix
                                  </div>
                                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                    {visionResult.evidenceItems.map((ev, idx) => (
                                      <div
                                        key={idx}
                                        className="rounded-lg border border-slate-800 bg-slate-900/60 p-2 space-y-1"
                                      >
                                        <div className="flex items-center justify-between gap-2">
                                          <span className="text-[11px] font-semibold text-white">
                                            {ev.indicator}
                                          </span>
                                          <span
                                            className={`rounded px-1.5 py-0.5 font-mono text-[9px] font-bold ${
                                              ev.status === 'DETECTED'
                                                ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/35'
                                                : ev.status === 'UNKNOWN'
                                                  ? 'bg-amber-500/15 text-amber-300 border border-amber-500/35'
                                                  : 'bg-slate-800 text-slate-400 border border-slate-700'
                                            }`}
                                          >
                                            {ev.status}
                                          </span>
                                        </div>
                                        <p className="text-[10px] text-slate-300 break-words">
                                          {ev.evidence}
                                        </p>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}

                            {/* URL Analysis Evidence */}
                            {visionResult.urlEvidence &&
                              visionResult.urlEvidence.length > 0 && (
                                <div className="space-y-1.5">
                                  <div className="text-[10px] font-mono uppercase text-slate-400 font-bold">
                                    URL Analysis Evidence ({visionResult.urlEvidence.length})
                                  </div>
                                  {visionResult.urlEvidence.map((ue, idx) => (
                                    <div
                                      key={idx}
                                      className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 space-y-1 text-[11px]"
                                    >
                                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                                        <span className="font-mono text-cyan-200 break-all">
                                          {ue.exact_url}
                                        </span>
                                        <span className="font-mono text-[10px] text-slate-300">
                                          {ue.url_classification} • {ue.https_status} •{' '}
                                          {ue.ownership_reputation_verified
                                            ? 'Official Verified'
                                            : 'Ownership Unverified'}
                                        </span>
                                      </div>
                                      <div className="text-[10px] text-slate-400 font-mono">
                                        Host: {ue.hostname || 'n/a'} • Domain:{' '}
                                        {ue.registered_domain || 'n/a'} • Category:{' '}
                                        {ue.domain_category || 'UNVERIFIED'}
                                        {ue.platform_owner
                                          ? ` • Platform: ${ue.platform_owner}`
                                          : ''}{' '}
                                        • Redirect: {ue.redirect_status}
                                      </div>
                                      <p className="text-[11px] text-slate-300">
                                        {ue.verification_note}
                                      </p>
                                    </div>
                                  ))}
                                </div>
                              )}

                            {/* OCR & Image Forensics Summary */}
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                              {visionResult.ocrEvidence && (
                                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 space-y-1 text-[11px]">
                                  <div className="text-[10px] font-mono uppercase text-cyan-300 font-bold">
                                    OCR Evidence ({visionResult.ocrEvidence.ocr_status})
                                  </div>
                                  <p className="text-slate-300">
                                    {visionResult.ocrEvidence.ocr_note}
                                  </p>
                                  {visionResult.ocrEvidence.safety_disclaimers
                                    .length > 0 && (
                                    <div className="text-[10px] text-emerald-300">
                                      Safety disclaimer:{' '}
                                      {visionResult.ocrEvidence.safety_disclaimers.join(
                                        '; '
                                      )}
                                    </div>
                                  )}
                                  {visionResult.ocrEvidence.suspicious_phrases
                                    .length > 0 && (
                                    <div className="text-[10px] text-red-300">
                                      Suspicious phrases:{' '}
                                      {visionResult.ocrEvidence.suspicious_phrases.join(
                                        ', '
                                      )}
                                    </div>
                                  )}
                                </div>
                              )}

                              {visionResult.imageForensics && (
                                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 space-y-1 text-[11px]">
                                  <div className="text-[10px] font-mono uppercase text-indigo-300 font-bold">
                                    Image Forensics ({visionResult.imageForensics.image_integrity_status})
                                  </div>
                                  <div className="font-mono text-[10px] text-slate-300 break-all">
                                    SHA-256: {visionResult.imageForensics.sha256_hash.slice(0, 24)}…
                                  </div>
                                  <div className="font-mono text-[10px] text-slate-400">
                                    ELA: {visionResult.imageForensics.ela_status}
                                    {visionResult.imageForensics.ela_anomaly_score !==
                                    null
                                      ? ` (${visionResult.imageForensics.ela_anomaly_score}/100)`
                                      : ''}{' '}
                                    • QR: {visionResult.imageForensics.qr_visual_detection}
                                  </div>
                                  <p className="text-[10px] text-slate-400">
                                    {visionResult.imageForensics.forensic_note}
                                  </p>
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  {/* 2. Extracted Post Text & Decoded QR Payload */}
                  <div className="rounded-xl border border-slate-800 bg-slate-950/85 p-3.5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-mono uppercase tracking-wider text-cyan-300 font-bold">
                        Extracted Post Text
                      </span>
                      {visionResult.upiVpa &&
                        visionResult.upiVpa !== 'None detected' &&
                        visionResult.upiVpa !== 'Unavailable' && (
                          <span className="rounded bg-amber-500/15 border border-amber-400/30 px-2 py-0.5 font-mono text-[10px] text-amber-200">
                            UPI: {visionResult.upiVpa}
                          </span>
                        )}
                    </div>

                    <textarea
                      rows={4}
                      value={editableVisualText}
                      onChange={(e) => setEditableVisualText(e.target.value)}
                      placeholder="No OCR text detected — optionally paste post/screenshot text here before training..."
                      className="w-full rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-2 text-xs sm:text-[13px] text-slate-100 leading-relaxed placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                    />

                    {visionResult.qrCodes.length > 0 && (
                      <div className="space-y-2 pt-1">
                        <div className="text-[10px] font-mono uppercase tracking-wider text-amber-300 font-bold">
                          Decoded QR Payload ({visionResult.qrCodes.length} decoded
                          {visionResult.qrEvidence?.total_detected_count !==
                          undefined
                            ? ` / ${visionResult.qrEvidence.total_detected_count} detected`
                            : ''}
                          )
                        </div>
                        {visionResult.qrCodes.map((qr, idx) => (
                          <div
                            key={idx}
                            className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-2.5 space-y-1.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="rounded bg-slate-900 border border-amber-400/35 px-1.5 py-0.5 font-mono text-[10px] uppercase text-amber-300 font-bold">
                                  {qr.payload_type || qr.type}
                                </span>
                                {qr.hostname && (
                                  <span className="rounded bg-slate-900 border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200">
                                    {qr.hostname}
                                  </span>
                                )}
                                {qr.https_status &&
                                  qr.https_status !== 'NOT_APPLICABLE' && (
                                    <span className="rounded bg-slate-900 border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                      {qr.https_status}
                                    </span>
                                  )}
                                {qr.platform_owner && (
                                  <span className="rounded bg-slate-900 border border-cyan-500/35 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200">
                                    {qr.platform_owner}
                                  </span>
                                )}
                                {qr.domain_reputation &&
                                  qr.domain_reputation !== 'NOT_APPLICABLE' && (
                                    <span className="rounded bg-slate-900 border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                      {qr.domain_reputation}
                                    </span>
                                  )}
                              </div>
                              {qr.risk_flags.length > 0 && (
                                <span className="font-mono text-[10px] text-red-300">
                                  {qr.risk_flags.length} risk flag(s)
                                </span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-amber-100 break-all">
                              {qr.payload}
                            </div>
                            {qr.risk_flags.length > 0 && (
                              <ul className="text-[11px] text-red-200 space-y-0.5">
                                {qr.risk_flags.map((flag, fIdx) => (
                                  <li key={fIdx}>• {flag}</li>
                                ))}
                              </ul>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    {visionResult.ocrNote && (
                      <p className="text-[11px] font-mono text-slate-400">
                        {visionResult.ocrNote}
                      </p>
                    )}
                  </div>

                  {/* 3. Company / Post Claim Check (RAG KB) */}
                  {visionResult.companyCheck?.matched && (
                    <div className="rounded-xl border border-indigo-400/25 bg-indigo-500/5 p-3.5 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] font-mono uppercase tracking-wider text-indigo-300 font-bold">
                          Company / Institution Claim Check
                        </span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {visionResult.companyCheck.claim_support_status &&
                            visionResult.companyCheck.claim_support_status !==
                              'NOT_APPLICABLE' && (
                              <span
                                className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                                  visionResult.companyCheck.claim_support_status ===
                                  'SUPPORTS'
                                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                                    : visionResult.companyCheck.claim_support_status ===
                                        'CONTRADICTS'
                                      ? 'border-red-500/40 bg-red-500/15 text-red-300'
                                      : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                                }`}
                              >
                                {visionResult.companyCheck.claim_support_status}
                              </span>
                            )}
                          <span
                            className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                              visionResult.companyCheck.link_alignment === 'VERIFIED_OFFICIAL'
                                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                                : visionResult.companyCheck.link_alignment === 'MISMATCH'
                                  ? 'border-red-500/40 bg-red-500/15 text-red-300'
                                  : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                            }`}
                          >
                            {visionResult.companyCheck.link_alignment}
                          </span>
                        </div>
                      </div>

                      {visionResult.companyCheck.claim_checked && (
                        <div className="text-[11px] text-slate-300">
                          <span className="text-slate-400">Claim Checked: </span>
                          <span className="font-medium text-white">
                            {visionResult.companyCheck.claim_checked}
                          </span>
                          {visionResult.companyCheck.source_document && (
                            <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                              Source: {visionResult.companyCheck.source_document}
                              {visionResult.companyCheck.source_freshness
                                ? ` • Updated: ${visionResult.companyCheck.source_freshness}`
                                : ''}
                            </div>
                          )}
                        </div>
                      )}

                      {(visionResult.companyCheck.matched_companies.length > 0 ||
                        (visionResult.companyCheck.extracted_institutions
                          ?.length ?? 0) > 0) && (
                        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                          <span className="text-slate-400">Claimed Entity:</span>
                          {[
                            ...visionResult.companyCheck.matched_companies,
                            ...(visionResult.companyCheck
                              .extracted_institutions || []),
                          ].map((c) => (
                            <span
                              key={c}
                              className="rounded bg-slate-900 border border-indigo-400/30 px-2 py-0.5 font-semibold text-indigo-200"
                            >
                              {c}
                            </span>
                          ))}
                          {visionResult.companyCheck.institutional_context_types?.map(
                            (ctx) => (
                              <span
                                key={ctx}
                                className="rounded bg-slate-900 border border-amber-400/30 px-1.5 py-0.5 font-mono text-[10px] text-amber-200"
                              >
                                {ctx}
                              </span>
                            )
                          )}
                          {visionResult.companyCheck.official_domains.slice(0, 3).map((d) => (
                            <span
                              key={d}
                              className="rounded bg-slate-900 border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200"
                            >
                              {d}
                            </span>
                          ))}
                        </div>
                      )}

                      {visionResult.companyCheck.retrieved_notes.length > 0 && (
                        <ul className="space-y-1 text-xs text-slate-200 leading-relaxed">
                          {visionResult.companyCheck.retrieved_notes.map((n, idx) => (
                            <li key={idx}>• {n}</li>
                          ))}
                        </ul>
                      )}

                      {visionResult.companyCheck.check_steps.length > 0 && (
                        <div className="pt-1 border-t border-indigo-400/15 space-y-1">
                          <div className="text-[10px] font-mono uppercase text-slate-400">
                            Verification Steps
                          </div>
                          <ul className="space-y-0.5 text-[11px] text-slate-300">
                            {visionResult.companyCheck.check_steps.map((s, idx) => (
                              <li key={idx}>✓ {s}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}

                  {/* 3. Mark & Train as Scam / Safe + Vault Actions */}
                  <div className="pt-1 space-y-3 border-t border-slate-800/80">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold text-slate-300">
                        Train URL &amp; Visual Matter Model
                      </span>
                      {urlMatterStats && (
                        <span className="font-mono text-[11px] text-slate-400">
                          {urlMatterStats.total_samples} trained samples
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        disabled={visionTrainBusy}
                        onClick={() => void handleTrainVisualMatter(1)}
                        className="rounded-xl border border-red-500/40 bg-red-500/15 hover:bg-red-500/25 disabled:opacity-50 px-3.5 py-2 text-xs font-bold text-red-200 transition cursor-pointer"
                      >
                        Mark &amp; Train as Scam
                      </button>
                      <button
                        type="button"
                        disabled={visionTrainBusy}
                        onClick={() => void handleTrainVisualMatter(0)}
                        className="rounded-xl border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-50 px-3.5 py-2 text-xs font-bold text-emerald-200 transition cursor-pointer"
                      >
                        Mark &amp; Train as Safe
                      </button>
                      <button
                        type="button"
                        onClick={() => onChangeTab('fusion')}
                        className="rounded-xl border border-cyan-500/35 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-2 text-xs font-semibold text-cyan-300 transition cursor-pointer"
                      >
                        Open Risk Fusion
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleSaveVault(visionResult)}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 px-3 py-2 text-xs font-semibold text-white transition cursor-pointer"
                      >
                        <FileLock2 className="h-3.5 w-3.5" />
                        Save to SHA-256 Vault
                      </button>
                    </div>

                    {visionTrainNotice && (
                      <div className="space-y-1.5">
                        <div className="text-[11px] font-mono text-cyan-200">
                          {visionTrainNotice}
                        </div>
                        {visionTrainingStatus && (
                          <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                            <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 text-emerald-300">
                              ✓ Feedback received &amp; saved (
                              {visionTrainingStatus.unique_samples} unique)
                            </span>
                            <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 text-emerald-300">
                              ✓ Model retrained
                            </span>
                            <span className="rounded border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 text-cyan-200">
                              ✓ Version: {visionTrainingStatus.model_version}
                            </span>
                            <span className="rounded border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 text-cyan-200">
                              ✓ Updated model used in re-scan
                            </span>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <div className="py-20 text-center space-y-2.5">
                  <QrCode className="h-9 w-9 text-cyan-400/50 mx-auto" />
                  <p className="text-xs text-slate-400 max-w-sm mx-auto">
                    Upload a scam poster, WhatsApp/Telegram screenshot, or UPI QR image and click <strong className="text-slate-200">Scan Image</strong>.
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB D: UNIFIED RISK FUSION OUTPUT */}
      {activeTab === 'fusion' && (
        <div className="kavach-card rounded-2xl p-6 space-y-6">
          {latestFusion ? (
            <>
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
                <div className="lg:col-span-4 flex flex-col items-center justify-center border-b lg:border-b-0 lg:border-r border-slate-800 pb-6 lg:pb-0 lg:pr-6">
                  <RadialGauge
                    value={latestFusion.riskScore}
                    label={latestFusion.verdict}
                    sublabel="Unified Risk Score"
                    mode="risk"
                    size={196}
                  />
                  <div className="mt-3">
                    <SeverityBadge verdict={latestFusion.verdict} size="lg" />
                  </div>
                </div>

                <div className="lg:col-span-8 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs uppercase tracking-wider text-cyan-400">
                      Source Modality: {latestFusion.modality}
                    </span>
                    <div className="flex gap-2">
                      {nlpResult && (
                        <span className="rounded-md bg-slate-900 border border-slate-700 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                          NLP: {nlpResult.riskScore}
                        </span>
                      )}
                      {voiceResult && (
                        <span className="rounded-md bg-slate-900 border border-slate-700 px-2 py-0.5 font-mono text-[10px] text-rose-300">
                          Voice: {voiceResult.riskScore}
                        </span>
                      )}
                      {visionResult && (
                        <span className="rounded-md bg-slate-900 border border-slate-700 px-2 py-0.5 font-mono text-[10px] text-amber-300">
                          Visual/QR: {visionResult.riskScore}
                        </span>
                      )}
                    </div>
                  </div>

                  <h2 className="text-xl font-bold text-white">
                    Unified Multi-Modal Threat Assessment
                  </h2>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    {latestFusion.summary}
                  </p>

                  {/* Actionable Do's and Don'ts */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
                    <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4">
                      <h3 className="text-xs font-bold uppercase tracking-wider text-emerald-400 mb-2">
                        Recommended Do&apos;s
                      </h3>
                      <ul className="space-y-1.5 text-xs text-slate-200">
                        {latestFusion.dos.map((item, idx) => (
                          <li key={idx} className="flex items-start gap-2">
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0 mt-0.5" />
                            <span>{item}</span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="rounded-xl border border-red-500/30 bg-red-500/5 p-4">
                      <h3 className="text-xs font-bold uppercase tracking-wider text-red-400 mb-2">
                        Critical Don&apos;ts
                      </h3>
                      <ul className="space-y-1.5 text-xs text-slate-200">
                        {latestFusion.donts.map((item, idx) => (
                          <li key={idx} className="flex items-start gap-2">
                            <ShieldAlert className="h-3.5 w-3.5 text-red-400 shrink-0 mt-0.5" />
                            <span>{item}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  {/* Primary Action Buttons */}
                  <div className="flex flex-wrap items-center gap-3 pt-2">
                    <button
                      onClick={() => handleSaveVault(latestFusion)}
                      disabled={savingVault}
                      className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 px-5 py-3 text-xs font-bold text-white shadow-lg shadow-emerald-900/30 transition cursor-pointer"
                    >
                      <FileLock2 className="h-4 w-4" />
                      {savingVault
                        ? 'Generating SHA-256 Digest...'
                        : 'Save to SHA-256 Evidence Vault'}
                    </button>

                    <button
                      onClick={() => onEscalateToCopilot(latestFusion)}
                      className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 px-5 py-3 text-xs font-bold text-white shadow-lg shadow-red-900/30 transition cursor-pointer"
                    >
                      <MessageSquareWarning className="h-4 w-4" />
                      Escalate to Live Co-Pilot
                    </button>
                  </div>
                </div>
              </div>
            </>
          ) : (
            <div className="py-16 text-center text-sm text-slate-400">
              Run any scan in Tabs A, B, or C to generate a Unified Risk Fusion
              Output.
            </div>
          )}
        </div>
      )}
    </div>
  );
};
