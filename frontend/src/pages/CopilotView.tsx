import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  AudioLines,
  BellRing,
  Bot,
  BrainCircuit,
  CheckCircle2,
  FileLock2,
  HelpCircle,
  Languages,
  ListChecks,
  Mic,
  MicOff,
  Paperclip,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  User,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { COPILOT_SCENARIOS } from '../data/presets';
import {
  analyzeVoiceCall,
  detectInputLanguageLabel,
  fetchMlModelStatus,
  matchCopilotInstruction,
  submitMlFeedback,
  type CopilotMatchContext,
  type MlModelStats,
} from '../services/api';
import type {
  BilingualInstruction,
  CopilotMessage,
  EvidenceRecord,
  LanguageCode,
  TrustedContact,
  VerdictLevel,
} from '../types/kavach';

interface BrowserSpeechRecognitionEvent {
  results: ArrayLike<
    ArrayLike<{ transcript: string }> & { isFinal?: boolean }
  >;
}

interface BrowserSpeechRecognition {
  lang: string;
  interimResults: boolean;
  maxAlternatives: number;
  continuous: boolean;
  onresult: ((event: BrowserSpeechRecognitionEvent) => void) | null;
  onerror: ((event: { error?: string }) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
}

type SpeechRecognitionCtor = new () => BrowserSpeechRecognition;

interface CopilotViewProps {
  messages: CopilotMessage[];
  onSendMessage: (userText: string, context?: CopilotMatchContext) => void;
  language: LanguageCode;
  onChangeLanguage: (lang: LanguageCode) => void;
  contacts: TrustedContact[];
  onTriggerFamilySos: (reason: string) => Promise<void>;
  onSaveIncidentToVault: (params: {
    threatCategory: string;
    riskScore: number;
    verdict: VerdictLevel;
    summary: string;
    transcriptContext: string;
  }) => Promise<EvidenceRecord>;
}

export const CopilotView: React.FC<CopilotViewProps> = ({
  messages,
  onSendMessage,
  language,
  onChangeLanguage,
  contacts,
  onTriggerFamilySos,
  onSaveIncidentToVault,
}) => {
  const [input, setInput] = useState('');
  const [sosDispatching, setSosDispatching] = useState(false);
  const [sosSentTime, setSosSentTime] = useState<string | null>(null);

  // Voice TTS & STT state
  const [isSpeaking, setIsSpeaking] = useState(false);
  const [ttsNotice, setTtsNotice] = useState<string | null>(null);
  const [isListening, setIsListening] = useState(false);
  const [micNotice, setMicNotice] = useState<string | null>(null);
  const [audioAnalyzing, setAudioAnalyzing] = useState<string | null>(null);

  // Direct Vault Save state
  const [savingVault, setSavingVault] = useState(false);
  const [lastSavedRecord, setLastSavedRecord] = useState<EvidenceRecord | null>(
    null
  );
  const [latestAudioRisk, setLatestAudioRisk] = useState<{
    score: number;
    verdict: VerdictLevel;
    summary: string;
  } | null>(null);

  // Live Call ML Training state
  const [mlStats, setMlStats] = useState<MlModelStats | null>(null);
  const [mlFeedbackBusy, setMlFeedbackBusy] = useState(false);
  const [mlFeedbackNotice, setMlFeedbackNotice] = useState<string | null>(null);

  useEffect(() => {
    void fetchMlModelStatus().then((stats) => {
      if (stats) setMlStats(stats);
    });
  }, []);

  const chatEndRef = useRef<HTMLDivElement | null>(null);
  const recognitionRef = useRef<BrowserSpeechRecognition | null>(null);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length]);

  useEffect(() => {
    return () => {
      if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
        window.speechSynthesis.cancel();
      }
      if (recognitionRef.current) {
        try {
          recognitionRef.current.stop();
        } catch {
          // ignore
        }
      }
    };
  }, []);

  const activeGuardians = contacts.filter((c) => c.notifyOnCritical);

  const stopSpeech = () => {
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
    }
    setIsSpeaking(false);
  };

  const speakInstruction = (inst: BilingualInstruction) => {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) {
      setTtsNotice('Text-to-Speech (speechSynthesis) is not supported in this browser.');
      return;
    }

    if (isSpeaking) {
      stopSpeech();
      return;
    }

    setTtsNotice(null);
    const title = language === 'te' ? inst.titleTe : inst.titleEn;
    const reality = language === 'te' ? inst.realityCheckTe : inst.realityCheckEn;
    const questions = (
      language === 'te' ? inst.questionsToAskTe : inst.questionsToAskEn
    )?.join('. ');
    const steps = (language === 'te' ? inst.stepsTe : inst.stepsEn).join('. ');
    const postCall = (
      language === 'te' ? inst.endOfCallActionsTe : inst.endOfCallActionsEn
    )?.join('. ');
    const neverDo = (language === 'te' ? inst.neverDoTe : inst.neverDoEn).join('. ');
    const fullText = [title, reality, questions, steps, postCall, neverDo]
      .filter(Boolean)
      .join('. ');

    try {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(fullText);
      const targetLang = language === 'te' ? 'te-IN' : 'en-IN';
      utterance.lang = targetLang;
      utterance.rate = 0.96;

      const voices = window.speechSynthesis.getVoices();
      const matchedVoice =
        voices.find((v) => v.lang.toLowerCase() === targetLang.toLowerCase()) ||
        voices.find((v) =>
          v.lang.toLowerCase().startsWith(language === 'te' ? 'te' : 'en')
        );
      if (matchedVoice) {
        utterance.voice = matchedVoice;
      }

      utterance.onend = () => setIsSpeaking(false);
      utterance.onerror = () => {
        setIsSpeaking(false);
        setTtsNotice(
          `Audio readout could not play for ${targetLang} on this device.`
        );
      };

      setIsSpeaking(true);
      window.speechSynthesis.speak(utterance);
    } catch {
      setIsSpeaking(false);
      setTtsNotice('Unable to initialize browser audio readout.');
    }
  };

  const handleReadLatest = () => {
    const latestAssistant = [...messages]
      .reverse()
      .find((m) => m.sender === 'assistant' && m.instruction);
    const inst =
      latestAssistant?.instruction || COPILOT_SCENARIOS[0].instruction;
    speakInstruction(inst);
  };

  const handleToggleMic = () => {
    setMicNotice(null);
    if (isListening && recognitionRef.current) {
      recognitionRef.current.stop();
      setIsListening(false);
      return;
    }

    const win = window as unknown as {
      SpeechRecognition?: SpeechRecognitionCtor;
      webkitSpeechRecognition?: SpeechRecognitionCtor;
    };
    const Recognition = win.SpeechRecognition || win.webkitSpeechRecognition;

    if (!Recognition) {
      setMicNotice(
        'Voice Mic (SpeechRecognition) is unavailable in this browser. Type or attach a call audio file instead.'
      );
      return;
    }

    try {
      const recognition = new Recognition();
      recognition.lang = language === 'te' ? 'te-IN' : 'en-IN';
      recognition.interimResults = true;
      recognition.maxAlternatives = 1;
      recognition.continuous = false;

      recognition.onresult = (event) => {
        let combined = '';
        for (let i = 0; i < event.results.length; i++) {
          combined += event.results[i][0]?.transcript || '';
        }
        if (combined.trim()) {
          setInput(combined.trim());
        }
      };

      recognition.onerror = (ev) => {
        setIsListening(false);
        setMicNotice(
          ev.error === 'not-allowed'
            ? 'Microphone permission denied. Please allow mic access or type below.'
            : 'Voice capture interrupted. You can type or attach an audio file.'
        );
      };

      recognition.onend = () => {
        setIsListening(false);
      };

      recognitionRef.current = recognition;
      setIsListening(true);
      recognition.start();
    } catch {
      setIsListening(false);
      setMicNotice('Failed to start voice recognition.');
    }
  };

  const handleAudioAttach = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    setAudioAnalyzing(file.name);
    setMicNotice(null);

    const res = await analyzeVoiceCall(file.name, '', false, file);
    setAudioAnalyzing(null);

    const effectiveTranscript =
      res.transcript ||
      `Audio file '${file.name}' analyzed (${res.riskScore}/100, ${res.verdict}).`;
    setLatestAudioRisk({
      score: res.riskScore,
      verdict: res.verdict,
      summary: res.summary,
    });

    onSendMessage(
      `[Audio Analyzed: ${file.name} • Risk ${res.riskScore}/100 (${res.verdict}) • ${res.speakingRateWpm} WPM] ${effectiveTranscript}`,
      {
        riskScore: res.riskScore,
        verdict: res.verdict,
        mlVerdict: res.mlVerdict,
        mlFakeProbability: res.mlFakeProbability,
        topSignals: res.topSignals,
        audioFilename: res.audioFilename || file.name,
        speakingRateWpm: res.speakingRateWpm,
        claimedAgency: res.claimedAgency,
      }
    );
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim()) return;
    onSendMessage(input.trim());
    setInput('');
    setMicNotice(null);
  };

  const handleTriggerSos = async () => {
    setSosDispatching(true);
    await onTriggerFamilySos(
      'Triggered from Live Scam Co-Pilot during active call/message intervention'
    );
    setSosDispatching(false);
    setSosSentTime(new Date().toLocaleTimeString());
  };

  const handleSaveToVault = async () => {
    setSavingVault(true);
    const userMessages = messages.filter((m) => m.sender === 'user');
    const latestUserText =
      userMessages[userMessages.length - 1]?.text ||
      COPILOT_SCENARIOS[0].userPrompt;
    const latestBot = [...messages]
      .reverse()
      .find((m) => m.sender === 'assistant');

    const verdict: VerdictLevel =
      latestBot?.detectedRisk || latestAudioRisk?.verdict || 'SUSPICIOUS';
    const riskScore =
      latestAudioRisk?.score ??
      (verdict === 'CRITICAL SCAM' ? 92 : verdict === 'SUSPICIOUS' ? 55 : 16);
    const threatCategory =
      latestBot?.instruction?.titleEn ||
      'Live Co-Pilot Active Scam Intervention';

    const record = await onSaveIncidentToVault({
      threatCategory,
      riskScore,
      verdict,
      summary:
        latestAudioRisk?.summary ||
        `Co-Pilot incident logged (${language === 'te' ? 'Telugu' : 'English'}): ${latestUserText.slice(0, 160)}`,
      transcriptContext: messages.map((m) => m.text).join(' '),
    });
    setLastSavedRecord(record);
    setSavingVault(false);
  };

  const handleCopilotMlTrain = async (label: 'fake' | 'real') => {
    const userMsgs = messages.filter((m) => m.sender === 'user');
    const latest = userMsgs[userMsgs.length - 1]?.text || '';
    const cleaned = latest.replace(/^\[Audio Analyzed:[^\]]+\]\s*/i, '').trim();
    if (!cleaned || cleaned.toLowerCase() === 'no speech matter detected in media') {
      setMlFeedbackNotice(
        'Send or attach real call matter first before labeling it for ML training.'
      );
      return;
    }
    setMlFeedbackBusy(true);
    setMlFeedbackNotice(null);
    const updated = await submitMlFeedback(cleaned, label);
    setMlFeedbackBusy(false);
    if (!updated) {
      setMlFeedbackNotice('Backend offline — start FastAPI to retrain the ML model.');
      return;
    }
    setMlStats(updated);
    setMlFeedbackNotice(
      `Trained as ${label === 'fake' ? 'FAKE CALL' : 'REAL CALL'} (${updated.sample_count} samples).`
    );
  };

  return (
    <div className="space-y-6">
      {/* Header + Language Toggle + TTS Control */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
            Live Scam Co-Pilot
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            {language === 'te'
              ? 'డిజిటల్ అరెస్ట్, UPI QR లేదా స్క్రీన్-షేరింగ్ మోసాల సమయంలో తక్షణ తెలుగు/ఇంగ్లీష్ సహాయం.'
              : 'Real-time voice & multilingual RAG survival guidance during active Digital Arrest, UPI QR, or remote-access scams.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 self-start">
          {/* Read Aloud (TTS) Button */}
          <button
            type="button"
            onClick={handleReadLatest}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-bold transition cursor-pointer ${
              isSpeaking
                ? 'border-amber-400/50 bg-amber-500/20 text-amber-200 animate-pulse'
                : 'border-emerald-500/35 bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-200'
            }`}
          >
            {isSpeaking ? (
              <>
                <VolumeX className="h-4 w-4" />
                <span>Stop Audio</span>
              </>
            ) : (
              <>
                <Volume2 className="h-4 w-4" />
                <span>
                  {language === 'te'
                    ? 'బిగ్గరగా చదవండి (TTS)'
                    : 'Read Aloud (TTS)'}
                </span>
              </>
            )}
          </button>

          {/* Language Toggle (English / Telugu) */}
          <div className="inline-flex items-center gap-1 rounded-xl border border-cyan-400/30 bg-slate-900/90 p-1">
            <div className="px-2.5 py-1.5 text-xs text-slate-400 flex items-center gap-1.5">
              <Languages className="h-3.5 w-3.5 text-cyan-400" />
              <span className="hidden sm:inline">Language:</span>
            </div>
            <button
              onClick={() => {
                stopSpeech();
                onChangeLanguage('en');
              }}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-bold transition cursor-pointer ${
                language === 'en'
                  ? 'bg-cyan-500 text-slate-950 shadow'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              English
            </button>
            <button
              onClick={() => {
                stopSpeech();
                onChangeLanguage('te');
              }}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-bold transition cursor-pointer ${
                language === 'te'
                  ? 'bg-cyan-500 text-slate-950 shadow'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              తెలుగు (Telugu)
            </button>
          </div>
        </div>
      </div>

      {ttsNotice && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          {ttsNotice}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Main Interactive Chat Column */}
        <div className="lg:col-span-8 kavach-card rounded-2xl flex flex-col overflow-hidden min-h-[580px] max-h-[750px]">
          {/* Quick Scenario Chips */}
          <div className="border-b border-sky-400/15 bg-slate-900/80 px-4 py-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400 flex items-center gap-1.5">
                <Sparkles className="h-3.5 w-3.5" />
                {language === 'te'
                  ? 'తక్షణ రక్షణ పరిస్థితులు (ఒకే క్లిక్ సహాయం)'
                  : 'Quick Panic Scenarios (One-Click Triage)'}
              </div>
              <span className="text-[10px] font-mono text-emerald-300/90">
                Instant Live-Call Triage (Mic / Text — No .mp4 conversion needed) • EN • తెలుగు • Tanglish • हिन्दी
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              {COPILOT_SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  onClick={() =>
                    onSendMessage(
                      language === 'te' ? sc.userPromptTe : sc.userPrompt
                    )
                  }
                  className="rounded-full border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-1.5 text-xs font-medium text-cyan-200 transition cursor-pointer text-left"
                >
                  {language === 'te' ? sc.chipLabelTe : sc.chipLabel}
                </button>
              ))}
            </div>
          </div>

          {/* Messages Stream */}
          <div className="flex-1 overflow-y-auto p-4 sm:p-5 space-y-4">
            {messages.map((msg) => {
              const isUser = msg.sender === 'user';
              const inst =
                msg.instruction ||
                (!isUser
                  ? matchCopilotInstruction(msg.text).instruction
                  : undefined);
              const detectedLang = isUser
                ? detectInputLanguageLabel(msg.text)
                : null;

              return (
                <div
                  key={msg.id}
                  className={`flex gap-3 ${isUser ? 'justify-end' : 'justify-start'}`}
                >
                  {!isUser && (
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-cyan-500/20 border border-cyan-400/40 text-cyan-300 mt-1">
                      <Bot className="h-4 w-4" />
                    </div>
                  )}

                  <div
                    className={`max-w-[90%] sm:max-w-[85%] rounded-2xl p-4 space-y-3 ${
                      isUser
                        ? 'bg-cyan-500/15 border border-cyan-400/35 text-slate-100'
                        : 'bg-slate-900/90 border border-slate-700/80 text-slate-100'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-300">
                          {isUser ? 'You' : 'KavachNet Co-Pilot'}
                        </span>
                        {detectedLang && (
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                            {detectedLang}
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        {!isUser && inst && (
                          <button
                            type="button"
                            onClick={() => speakInstruction(inst)}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 hover:bg-slate-700 px-2 py-0.5 text-[10px] font-semibold text-emerald-300 transition cursor-pointer"
                            title="Read aloud"
                          >
                            <Volume2 className="h-3 w-3" />
                            <span>{language === 'te' ? 'వినండి' : 'Listen'}</span>
                          </button>
                        )}
                        {msg.detectedRisk && (
                          <SeverityBadge verdict={msg.detectedRisk} />
                        )}
                        {msg.mlVerdict && (
                          <span
                            className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                              msg.mlVerdict === 'FAKE_SCAM'
                                ? 'border-red-500/40 bg-red-500/15 text-red-300'
                                : msg.mlVerdict === 'SUSPICIOUS'
                                  ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                                  : msg.mlVerdict === 'UNABLE_TO_VERIFY'
                                    ? 'border-slate-500/40 bg-slate-500/15 text-slate-300'
                                    : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                            }`}
                          >
                            {msg.mlVerdict === 'FAKE_SCAM'
                              ? 'FAKE CALL'
                              : msg.mlVerdict === 'REAL_CALL'
                                ? 'REAL CALL'
                                : msg.mlVerdict}
                            {msg.mlFakeProbability !== undefined &&
                            msg.mlFakeProbability !== null
                              ? ` • ${Math.round(msg.mlFakeProbability * 100)}%`
                              : ''}
                          </span>
                        )}
                        <span className="font-mono">{msg.timestamp}</span>
                      </div>
                    </div>

                    {isUser ? (
                      <p className="text-sm text-white leading-relaxed">
                        {msg.text}
                      </p>
                    ) : inst ? (
                      <div className="space-y-3">
                        <div
                          className={`rounded-xl border px-3.5 py-2.5 ${
                            msg.detectedRisk === 'SAFE' ||
                            inst.urgencyBadge === 'GUIDANCE'
                              ? 'border-emerald-500/35 bg-emerald-500/10'
                              : msg.detectedRisk === 'SUSPICIOUS' ||
                                  inst.urgencyBadge === 'HIGH ALERT'
                                ? 'border-amber-500/35 bg-amber-500/10'
                                : 'border-red-500/35 bg-red-500/10'
                          }`}
                        >
                          <div
                            className={`flex items-center gap-2 text-xs font-bold ${
                              msg.detectedRisk === 'SAFE' ||
                              inst.urgencyBadge === 'GUIDANCE'
                                ? 'text-emerald-300'
                                : msg.detectedRisk === 'SUSPICIOUS' ||
                                    inst.urgencyBadge === 'HIGH ALERT'
                                  ? 'text-amber-300'
                                  : 'text-red-300'
                            }`}
                          >
                            {msg.detectedRisk === 'SAFE' ||
                            inst.urgencyBadge === 'GUIDANCE' ? (
                              <ShieldCheck className="h-4 w-4 shrink-0" />
                            ) : msg.detectedRisk === 'SUSPICIOUS' ||
                              inst.urgencyBadge === 'HIGH ALERT' ? (
                              <AlertTriangle className="h-4 w-4 shrink-0" />
                            ) : (
                              <ShieldAlert className="h-4 w-4 shrink-0" />
                            )}
                            <span>
                              {language === 'te' ? inst.titleTe : inst.titleEn}
                            </span>
                          </div>
                          {msg.topSignals && msg.topSignals.length > 0 && (
                            <div className="mt-2 flex flex-wrap gap-1.5">
                              {msg.topSignals.map((sig, idx) => (
                                <span
                                  key={`${sig}-${idx}`}
                                  className="rounded bg-slate-950/75 border border-slate-700/80 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200"
                                >
                                  {sig}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>

                        {(language === 'te'
                          ? inst.realityCheckTe
                          : inst.realityCheckEn) && (
                          <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 px-3.5 py-2.5 text-xs text-cyan-100 leading-relaxed">
                            <span className="font-bold text-cyan-300 uppercase tracking-wider text-[10px] mr-1.5">
                              {language === 'te' ? 'వాస్తవ తనిఖీ (Reality Check):' : 'Reality Check:'}
                            </span>
                            {language === 'te'
                              ? inst.realityCheckTe
                              : inst.realityCheckEn}
                          </div>
                        )}

                        {((language === 'te'
                          ? inst.questionsToAskTe
                          : inst.questionsToAskEn) || []).length > 0 && (
                          <div className="rounded-xl border border-sky-400/25 bg-slate-950/75 p-3.5 space-y-2">
                            <div className="text-[11px] font-bold uppercase tracking-wider text-sky-300 flex items-center gap-1.5">
                              <HelpCircle className="h-3.5 w-3.5" />
                              {language === 'te'
                                ? 'కాల్ సమయంలో అడగాల్సిన ప్రశ్నలు (Questions to Ask Now)'
                                : 'Questions to Ask Now (During Call)'}
                            </div>
                            <ul className="space-y-1.5">
                              {(
                                (language === 'te'
                                  ? inst.questionsToAskTe
                                  : inst.questionsToAskEn) || []
                              ).map((q, idx) => (
                                <li
                                  key={idx}
                                  className="flex items-start gap-2 text-xs text-slate-100 leading-relaxed"
                                >
                                  <span className="font-mono text-[11px] font-bold text-sky-400 shrink-0">
                                    Q{idx + 1}.
                                  </span>
                                  <span>{q}</span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}

                        <div className="space-y-2">
                          <div className="text-[11px] font-bold uppercase tracking-wider text-emerald-400">
                            {language === 'te'
                              ? 'వెంటనే చేయాల్సిన దశలు (Steps)'
                              : 'Calm Step-by-Step Survival Instructions'}
                          </div>
                          <ol className="space-y-2">
                            {(language === 'te'
                              ? inst.stepsTe
                              : inst.stepsEn
                            ).map((step, i) => (
                              <li
                                key={i}
                                className="flex items-start gap-2.5 text-xs sm:text-[13px] text-slate-100 leading-relaxed"
                              >
                                <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-emerald-500/20 font-mono text-[10px] font-bold text-emerald-300 border border-emerald-500/35">
                                  {i + 1}
                                </span>
                                <span>{step}</span>
                              </li>
                            ))}
                          </ol>
                        </div>

                        {((language === 'te'
                          ? inst.endOfCallActionsTe
                          : inst.endOfCallActionsEn) || []).length > 0 && (
                          <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-3.5 space-y-2">
                            <div className="text-[11px] font-bold uppercase tracking-wider text-emerald-300 flex items-center gap-1.5">
                              <ListChecks className="h-3.5 w-3.5" />
                              {language === 'te'
                                ? 'కాల్ ముగిసిన తర్వాత చేయాల్సినవి (End of Call Next Steps)'
                                : 'What to Do at the End of the Call'}
                            </div>
                            <ol className="space-y-1.5">
                              {(
                                (language === 'te'
                                  ? inst.endOfCallActionsTe
                                  : inst.endOfCallActionsEn) || []
                              ).map((act, idx) => (
                                <li
                                  key={idx}
                                  className="flex items-start gap-2 text-xs text-emerald-100 leading-relaxed"
                                >
                                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0 mt-0.5" />
                                  <span>{act}</span>
                                </li>
                              ))}
                            </ol>
                          </div>
                        )}

                        <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-3 space-y-1.5">
                          <div className="text-[11px] font-bold uppercase tracking-wider text-amber-300 flex items-center gap-1.5">
                            <AlertTriangle className="h-3.5 w-3.5" />
                            {language === 'te'
                              ? 'ఇవి అస్సలు చేయవద్దు (NEVER DO THIS)'
                              : 'Never Do This'}
                          </div>
                          <ul className="space-y-1 text-xs text-amber-100/90">
                            {(language === 'te'
                              ? inst.neverDoTe
                              : inst.neverDoEn
                            ).map((n, idx) => (
                              <li key={idx}>• {n}</li>
                            ))}
                          </ul>
                        </div>

                        <div className="rounded-lg bg-slate-950/80 border border-slate-800 px-3 py-2 text-[11px] text-cyan-200 flex items-start gap-2">
                          <ShieldCheck className="h-3.5 w-3.5 text-cyan-400 shrink-0 mt-0.5" />
                          <span>
                            {language === 'te'
                              ? inst.legalNoteTe
                              : inst.legalNoteEn}
                          </span>
                        </div>
                      </div>
                    ) : (
                      <p className="text-sm text-slate-200">{msg.text}</p>
                    )}
                  </div>

                  {isUser && (
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-slate-800 border border-slate-700 text-slate-300 mt-1">
                      <User className="h-4 w-4" />
                    </div>
                  )}
                </div>
              );
            })}
            <div ref={chatEndRef} />
          </div>

          {/* Live Voice / Audio Status Banner */}
          {(isListening || audioAnalyzing || micNotice) && (
            <div className="border-t border-slate-800 bg-slate-950/90 px-4 py-2 flex items-center justify-between gap-2 text-xs">
              {isListening && (
                <span className="flex items-center gap-2 text-rose-300 font-semibold">
                  <span className="h-2 w-2 rounded-full bg-rose-500 animate-ping" />
                  Listening ({language === 'te' ? 'te-IN తెలుగు' : 'en-IN English'}) — speak into your microphone...
                </span>
              )}
              {audioAnalyzing && (
                <span className="flex items-center gap-2 text-cyan-300 font-semibold">
                  <AudioLines className="h-3.5 w-3.5 animate-pulse" />
                  Analyzing call recording ({audioAnalyzing}) via Voice Guard...
                </span>
              )}
              {micNotice && !isListening && !audioAnalyzing && (
                <span className="text-amber-300">{micNotice}</span>
              )}
            </div>
          )}

          {/* Composer Bar with Mic + Audio Attachment + Send */}
          <form
            onSubmit={handleSubmit}
            className="border-t border-sky-400/15 bg-slate-900/90 p-3.5 flex items-center gap-2"
          >
            <button
              type="button"
              onClick={handleToggleMic}
              title={
                language === 'te'
                  ? 'తెలుగు / ఇంగ్లీష్ వాయిస్ మైక్'
                  : 'Voice Mic Input (en-IN / te-IN)'
              }
              className={`inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border transition cursor-pointer ${
                isListening
                  ? 'border-red-400 bg-red-500/25 text-red-300 animate-pulse'
                  : 'border-slate-700 bg-slate-950 hover:border-cyan-400/50 text-slate-300 hover:text-cyan-300'
              }`}
            >
              {isListening ? (
                <MicOff className="h-4 w-4" />
              ) : (
                <Mic className="h-4 w-4" />
              )}
            </button>

            <label
              title="Attach call audio / MP4 (.mp4, .mp3, .wav, .m4a, .ogg, .webm)"
              className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-slate-700 bg-slate-950 hover:border-cyan-400/50 text-slate-300 hover:text-cyan-300 transition cursor-pointer"
            >
              <Paperclip className="h-4 w-4" />
              <input
                type="file"
                accept="audio/*,video/*,.mp3,.wav,.m4a,.ogg,.webm,.mp4"
                onChange={handleAudioAttach}
                className="hidden"
              />
            </label>

            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={
                language === 'te'
                  ? 'తెలుగు, Tanglish లేదా English లో కాల్ / మెసేజ్ వివరాలు టైప్ చేయండి లేదా మైక్ నొక్కండి...'
                  : 'Type in English, తెలుగు, Tanglish, or हिन्दी — or use Mic / Audio attach...'
              }
              className="flex-1 min-w-0 rounded-xl border border-slate-700 bg-slate-950/90 px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
            <button
              type="submit"
              disabled={!input.trim()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 px-4 py-2.5 text-xs font-bold text-slate-950 transition cursor-pointer shrink-0"
            >
              <Send className="h-4 w-4" />
              <span className="hidden sm:inline">
                {language === 'te' ? 'సహాయం పొందండి' : 'Get Guidance'}
              </span>
            </button>
          </form>
        </div>

        {/* Right Column: Family SOS Alert + Direct SHA-256 Vault Save */}
        <div className="lg:col-span-4 space-y-4">
          {/* Trigger Family SOS Alert */}
          <div className="kavach-card rounded-2xl border-red-500/35 p-5 space-y-4 relative overflow-hidden">
            <div className="absolute -right-10 -top-10 h-32 w-32 rounded-full bg-red-500/15 blur-2xl pointer-events-none" />
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-red-500/20 border border-red-500/40 text-red-400">
                <BellRing className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-white">
                  Trigger Family SOS Alert
                </h2>
                <p className="text-xs text-red-200/80">
                  Break Scammer Isolation Immediately
                </p>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">
              Digital Arrest &amp; extortion scammers force victims to stay on
              video calls alone. One tap notifies your trusted family guardians
              to call or intervene immediately.
            </p>

            {/* Preview Box */}
            <div className="rounded-xl border border-slate-800 bg-slate-950/85 p-3.5 space-y-2">
              <div className="text-[10px] font-mono uppercase tracking-wider text-amber-400">
                Live SOS Payload Preview
              </div>
              <p className="font-mono text-[11px] text-slate-300 leading-relaxed">
                [KAVACHNET SOS] High-risk scam intervention active. Please call
                immediately to verify safety &amp; prevent unauthorized UPI/bank
                transfer. Helpline: 1930.
              </p>
              <div className="pt-1 border-t border-slate-800/80 text-[11px] text-slate-400">
                Recipients ({activeGuardians.length}):{' '}
                <span className="text-cyan-300 font-medium">
                  {activeGuardians
                    .map((c) => `${c.name} (${c.relation})`)
                    .join(', ') || 'No active guardians'}
                </span>
              </div>
            </div>

            <button
              onClick={handleTriggerSos}
              disabled={sosDispatching || activeGuardians.length === 0}
              className="w-full flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 disabled:opacity-50 px-4 py-3 text-xs font-bold text-white shadow-lg shadow-red-900/35 transition cursor-pointer"
            >
              <BellRing className="h-4 w-4" />
              {sosDispatching
                ? 'Sending Instant Family Alert...'
                : `Trigger Family SOS Alert (${activeGuardians.length})`}
            </button>

            {sosSentTime && (
              <div className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                <span>
                  Instant SOS dispatched to {activeGuardians.length} family
                  contacts at {sosSentTime}.
                </span>
              </div>
            )}
          </div>

          {/* Direct Save Incident to SHA-256 Evidence Vault */}
          <div className="kavach-card rounded-2xl border-emerald-500/30 p-5 space-y-3">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 border border-emerald-500/35 text-emerald-300">
                <FileLock2 className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-sm font-bold text-white">
                  Save Incident to Evidence Vault
                </h2>
                <p className="text-[11px] text-slate-400">
                  Seal Co-Pilot transcript &amp; artifacts with SHA-256
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={handleSaveToVault}
              disabled={savingVault}
              className="w-full flex items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2.5 text-xs font-bold text-white transition cursor-pointer"
            >
              <FileLock2 className="h-4 w-4" />
              {savingVault
                ? 'Sealing SHA-256 Bundle...'
                : 'Save Incident to Evidence Vault'}
            </button>

            {lastSavedRecord && (
              <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3 space-y-1 text-xs text-emerald-200">
                <div className="flex items-center gap-1.5 font-semibold">
                  <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                  <span>Sealed as {lastSavedRecord.id}</span>
                </div>
                <div className="font-mono text-[10px] text-emerald-300/90 break-all">
                  SHA-256: {lastSavedRecord.sha256Hash.slice(0, 24)}...
                </div>
              </div>
            )}
          </div>

          {/* Train Call Authenticity ML Model */}
          <div className="kavach-card rounded-2xl border-indigo-400/25 p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <BrainCircuit className="h-4 w-4 text-indigo-300" />
                <span className="text-xs font-bold text-white">
                  Train Call ML Model
                </span>
              </div>
              {mlStats && (
                <span className="font-mono text-[10px] text-indigo-200">
                  {mlStats.sample_count} calls
                  {mlStats.cv_accuracy !== null
                    ? ` • ${Math.round(mlStats.cv_accuracy * 100)}%`
                    : ''}
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-400">
              Label the latest call/message as Fake or Real to retrain KavachNet&apos;s classifier live.
            </p>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                disabled={mlFeedbackBusy}
                onClick={() => void handleCopilotMlTrain('fake')}
                className="rounded-lg border border-red-500/40 bg-red-500/15 hover:bg-red-500/25 disabled:opacity-50 px-2.5 py-2 text-[11px] font-bold text-red-200 transition cursor-pointer"
              >
                Train as Fake Call
              </button>
              <button
                type="button"
                disabled={mlFeedbackBusy}
                onClick={() => void handleCopilotMlTrain('real')}
                className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-50 px-2.5 py-2 text-[11px] font-bold text-emerald-200 transition cursor-pointer"
              >
                Train as Real Call
              </button>
            </div>
            {mlFeedbackNotice && (
              <div className="text-[11px] text-cyan-200">{mlFeedbackNotice}</div>
            )}
          </div>

          {/* 1930 Golden Hour Tip */}
          <div className="kavach-card rounded-2xl p-4 space-y-2 border-cyan-500/20">
            <div className="text-xs font-bold text-cyan-300 uppercase tracking-wider">
              {language === 'te'
                ? 'భారత సైబర్ చట్టం ముఖ్య సూచనలు'
                : 'Indian Cyber Law Quick Facts'}
            </div>
            <ul className="space-y-1.5 text-xs text-slate-300 leading-relaxed">
              {language === 'te' ? (
                <>
                  <li>• ఏ పోలీస్/CBI/ED సంస్థ WhatsApp లేదా Skype లో అరెస్ట్ చేయదు.</li>
                  <li>• డబ్బు రావడానికి ఎప్పుడూ QR స్కాన్ లేదా UPI పిన్ అవసరం లేదు.</li>
                  <li>
                    • మోసం జరిగితే 2 గంటల్లోపు{' '}
                    <strong className="text-white font-mono">1930</strong> కు కాల్ చేయండి.
                  </li>
                </>
              ) : (
                <>
                  <li>• No police/CBI/ED arrest happens over WhatsApp or Skype.</li>
                  <li>• Never scan a QR code or enter UPI PIN to receive money.</li>
                  <li>
                    • Dial <strong className="text-white font-mono">1930</strong>{' '}
                    within 2 hours of fraud for bank lien freeze.
                  </li>
                </>
              )}
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
};
