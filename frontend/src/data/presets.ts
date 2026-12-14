import type {
  BilingualInstruction,
  EvidenceRecord,
  ShieldEngine,
  TamperRegion,
  TrustedContact,
  VoiceTranscriptSegment,
} from '../types/kavach';

export const SHIELD_ENGINES: ShieldEngine[] = [
  {
    id: 'nlp',
    name: 'NLP Text Shield',
    subtitle: 'Indic-BERT + Fear/Urgency Semantic Classifier',
    modelTag: 'indic-scam-roberta-v2',
    status: 'Active',
    accuracy: '97.4%',
    latencyMs: 38,
    scansToday: 142,
  },
  {
    id: 'voice',
    name: 'Whisper Voice Guard',
    subtitle: 'Faster-Whisper ASR + Digital Arrest Acoustic Profiler',
    modelTag: 'faster-whisper-medium-in',
    status: 'Active',
    accuracy: '95.8%',
    latencyMs: 112,
    scansToday: 29,
  },
  {
    id: 'vision',
    name: 'OpenCV ELA Vision',
    subtitle: 'Error Level Analysis + UPI QR Intent Decoder',
    modelTag: 'opencv-ela-90q + pyzbar',
    status: 'Calibrated',
    accuracy: '96.2%',
    latencyMs: 64,
    scansToday: 54,
  },
  {
    id: 'url',
    name: 'URL Entropy Engine',
    subtitle: 'Shannon Entropy + Lookalike Domain Age Detector',
    modelTag: 'url-entropy-whois-v3',
    status: 'Monitoring',
    accuracy: '98.1%',
    latencyMs: 21,
    scansToday: 318,
  },
];

export const NLP_PRESETS = {
  digitalArrest: {
    label: 'Test Digital Arrest SMS',
    message:
      'TRAI & MUMBAI CYBER CRIME NOTICE: Your mobile number & Aadhaar are linked to an illegal FedEx parcel containing narcotics & 5 fake passports. Case ID #MH-CBI-88412. You are placed under DIGITAL ARREST surveillance. Join Skype video verification within 30 minutes or local police will arrest you immediately. Do not disconnect or inform family.',
    url: 'https://cybercrime-gov-verify-case88412.top/trai-clearance',
  },
  fakeSbiKyc: {
    label: 'Test Fake SBI KYC Link',
    message:
      'Dear SBI YONO Customer, your account will be BLOCKED tonight at 11:59 PM due to incomplete PAN & KYC update! Click immediately to verify your netbanking & MPIN to avoid Rs. 1,50,000 penalty.',
    url: 'http://sbi-yono-kyc-update99x.xyz/verify/pan-login?ref=89421a',
  },
  fakeInternship: {
    label: 'Test Fake Internship Offer',
    message:
      'CONGRATULATIONS! You are selected for Software Engineer Intern (Stipend Rs 45,000/month WFH). Pay Rs 1,999 refundable registration fee & laptop kit deposit via UPI within 2 hours to confirm offer letter or your internship seat will be cancelled. Reply to WhatsApp HR only.',
    url: 'https://campus-offer-confirm-seat88.top/pay-registration',
  },
  paidCourseTrap: {
    label: 'Test Free Course Fee Trap',
    message:
      '100% FREE AI & ML Bootcamp with Verified Certificate! Hurry limited seats at https://free-ai-cert-india.xyz/register — pay nominal Rs 499 examination & certificate processing fee today to unlock completion badge.',
    url: '',
  },
  safeOfficial: {
    label: 'Test Safe Official Repo/Portal',
    message:
      'Hi team, please review our FastAPI documentation and official college portal updates here: https://fastapi.tiangolo.com/tutorial/ and https://github.com/fastapi/fastapi — zero registration charges.',
    url: '',
  },
};

export const VOICE_PRESET = {
  label: 'Load Sample CBI/TRAI Scam Call',
  fileName: 'CBI_TRAI_DigitalArrest_Recording_0912.wav',
  durationSec: 47,
  claimedAgency: 'TRAI / CBI Special Crime Branch (Mumbai)',
  speakingRateWpm: 188,
  baselineWpm: 124,
  impersonationConfidence: 96.4,
  acousticSpoofScore: 84.2,
  fullTranscript:
    'Hello, I am Inspector Rajesh Sharma calling from TRAI Headquarters and CBI Special Branch Mumbai. Your Aadhaar number ending in 4912 was used to ship a FedEx parcel to Taiwan with 140 grams of MDMA drugs. A non-bailable warrant is issued. Stay on this Skype video call—you are under digital arrest. Do not tell anyone or hang up. To clear your name from money laundering, transfer ₹1,85,000 to the RBI Supreme Court escrow verification account via UPI ID rbi.escrow.verify99@okaxis within 20 minutes.',
  segments: [
    {
      timestamp: '00:03',
      speaker: 'Caller',
      text: 'Hello, I am Inspector Rajesh Sharma calling from TRAI Headquarters and CBI Special Branch Mumbai.',
      flaggedPhrases: ['TRAI Headquarters', 'CBI Special Branch'],
      fearSpike: 72,
    },
    {
      timestamp: '00:14',
      speaker: 'Caller',
      text: 'Your Aadhaar number ending in 4912 was used to ship a FedEx parcel to Taiwan with 140 grams of MDMA drugs. A non-bailable warrant is issued.',
      flaggedPhrases: ['FedEx parcel', 'MDMA drugs', 'non-bailable warrant'],
      fearSpike: 95,
    },
    {
      timestamp: '00:28',
      speaker: 'Caller',
      text: 'Stay on this Skype video call—you are under digital arrest. Do not tell anyone or hang up.',
      flaggedPhrases: ['Skype video call', 'digital arrest', 'Do not tell anyone'],
      fearSpike: 98,
    },
    {
      timestamp: '00:39',
      speaker: 'Caller',
      text: 'Transfer ₹1,85,000 to the RBI Supreme Court escrow verification account via UPI ID rbi.escrow.verify99@okaxis within 20 minutes.',
      flaggedPhrases: ['RBI Supreme Court escrow', 'rbi.escrow.verify99@okaxis', 'within 20 minutes'],
      fearSpike: 99,
    },
  ] as VoiceTranscriptSegment[],
};

export const VISION_PRESET = {
  label: 'Load Sample Edited GPay Receipt',
  fileName: 'GPay_Receipt_Edited_24500_Screenshot.png',
  tamperingProbability: 94.6,
  elaPeakIntensity: 91,
  metadataMismatch:
    'EXIF software tag shows "PicsArt / Adobe Photoshop Express" re-encoding; JPEG quantization differs 4.8x around amount glyph & UTR field.',
  upiVpa: 'rajesh.traders88@okicici',
  merchantName: 'Sri Sai Electronics (Unverified Personal VPA)',
  claimedAmount: '₹24,500.00',
  utrNumber: '434719820411 (Font kerning & compression mismatch)',
  qrIntentType: 'PAY (Debit Risk)' as const,
  tamperRegions: [
    {
      id: 'amount',
      label: 'Amount Digit Splicing (₹24,500)',
      xPct: 26,
      yPct: 23,
      wPct: 48,
      hPct: 13,
      anomalyScore: 96,
    },
    {
      id: 'timestamp',
      label: 'Timestamp Re-render Artifact',
      xPct: 22,
      yPct: 40,
      wPct: 56,
      hPct: 7,
      anomalyScore: 84,
    },
    {
      id: 'utr',
      label: 'UTR / Transaction ID Clone Stamp',
      xPct: 12,
      yPct: 68,
      wPct: 76,
      hPct: 11,
      anomalyScore: 92,
    },
  ] as TamperRegion[],
};

export const INITIAL_EVIDENCE_VAULT: EvidenceRecord[] = [
  {
    id: 'KN-INC-2026-0941',
    timestampUtc: '2026-12-12 06:42:18 UTC',
    threatCategory: 'Digital Arrest (CBI / TRAI Impersonation)',
    sourceModality: 'Voice Guard',
    riskScore: 96,
    verdict: 'CRITICAL SCAM',
    sha256Hash: '8f4c9a12d7e30b5169c4f208a19d7e3b64a0f1298c4d5e6b7a801928374655ab',
    summary:
      'Impersonation of CBI & TRAI officers demanding ₹1,85,000 "RBI escrow verification" transfer over Skype video call.',
    scammerArtifacts: {
      urls: ['https://cybercrime-gov-verify-case88412.top/trai-clearance'],
      upiIds: ['rbi.escrow.verify99@okaxis'],
      phones: ['+91 9820411932'],
    },
    timeline: [
      '06:39 UTC — Incoming WhatsApp/VoIP call claiming TRAI SIM disconnection in 2 hours.',
      '06:40 UTC — Caller escalated to fake "Mumbai CBI Inspector" on video call showing forged police backdrop.',
      '06:41 UTC — Faster-Whisper Voice Guard flagged 96.4% impersonation confidence & digital arrest keywords.',
      '06:42 UTC — Evidence sealed with SHA-256 digest and queued for NCRP 1930 escalation.',
    ],
    reportedTo1930: true,
  },
  {
    id: 'KN-INC-2026-0938',
    timestampUtc: '2026-12-11 19:15:04 UTC',
    threatCategory: 'UPI Receipt Pixel Forgery (Fake GPay)',
    sourceModality: 'Visual & QR Shield',
    riskScore: 93,
    verdict: 'CRITICAL SCAM',
    sha256Hash: '3b91e74d02f8a651c48290de3f11b7a98c65e4d23a109f8e7d6c5b4a3210fed1',
    summary:
      'OpenCV Error Level Analysis detected spliced ₹24,500 amount digits and cloned UTR string on buyer payment screenshot.',
    scammerArtifacts: {
      urls: [],
      upiIds: ['rajesh.traders88@okicici'],
      phones: ['+91 9148200311'],
    },
    timeline: [
      '19:14 UTC — Received GPay payment confirmation image via WhatsApp for electronics pickup.',
      '19:14 UTC — Bank SMS & NPCI balance check showed ₹0 credited.',
      '19:15 UTC — OpenCV ELA detected 94.6% tampering probability around ₹24,500 and UTR block.',
    ],
    reportedTo1930: false,
  },
  {
    id: 'KN-INC-2026-0929',
    timestampUtc: '2026-12-11 11:08:51 UTC',
    threatCategory: 'Banking KYC Phishing (SBI YONO Lookalike)',
    sourceModality: 'NLP & URL',
    riskScore: 89,
    verdict: 'CRITICAL SCAM',
    sha256Hash: 'c720d814f9a35e6120b4c8d9e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4',
    summary:
      'High-urgency SMS threatening account freeze at 11:59 PM with high-entropy newly registered .xyz phishing domain.',
    scammerArtifacts: {
      urls: ['http://sbi-yono-kyc-update99x.xyz/verify/pan-login?ref=89421a'],
      upiIds: [],
      phones: ['+91 7011489203'],
    },
    timeline: [
      '11:08 UTC — SMS received from non-DLT 10-digit mobile number claiming SBI YONO suspension.',
      '11:08 UTC — URL Entropy Engine measured 4.52 bits/char entropy & domain age < 3 days.',
    ],
    reportedTo1930: true,
  },
  {
    id: 'KN-INC-2026-0914',
    timestampUtc: '2026-12-10 15:24:33 UTC',
    threatCategory: 'Suspicious QR Collect Request',
    sourceModality: 'Visual & QR Shield',
    riskScore: 68,
    verdict: 'SUSPICIOUS',
    sha256Hash: '5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b',
    summary:
      'OLX buyer sent a QR code claiming it would credit ₹8,500 advance, but decoded UPI intent is PAY (debit from victim).',
    scammerArtifacts: {
      urls: [],
      upiIds: ['army.canteen.pay77@ybl'],
      phones: ['+91 8826401928'],
    },
    timeline: [
      '15:23 UTC — Marketplace buyer insisted on scanning QR to "receive" advance amount.',
      '15:24 UTC — KavachNet blocked scan and alerted user that UPI PIN is never required to receive money.',
    ],
    reportedTo1930: false,
  },
];

export const INITIAL_TRUSTED_CONTACTS: TrustedContact[] = [
  {
    id: 'fam-1',
    name: 'Raghavendra Rao',
    relation: 'Father',
    phone: '+91 98490 22145',
    email: 'raghavendra.rao@example.in',
    notifyOnCritical: true,
    lastAlertedAt: '2026-12-12 06:42 UTC',
  },
  {
    id: 'fam-2',
    name: 'Ananya Reddy',
    relation: 'Sister',
    phone: '+91 99891 44710',
    email: 'ananya.reddy@example.in',
    notifyOnCritical: true,
  },
  {
    id: 'fam-3',
    name: 'Vikram Menon',
    relation: 'Trusted Friend / Cyber Volunteer',
    phone: '+91 97012 88390',
    email: 'vikram.menon@example.in',
    notifyOnCritical: false,
  },
];

export const COPILOT_SCENARIOS: Array<{
  id: string;
  chipLabel: string;
  chipLabelTe: string;
  userPrompt: string;
  userPromptTe: string;
  instruction: BilingualInstruction;
}> = [
  {
    id: 'digital-arrest',
    chipLabel: 'Someone claiming to be CBI/Police on video call',
    chipLabelTe: 'వీడియో కాల్‌లో CBI/పోలీస్ అని బెదిరిస్తున్నారు',
    userPrompt:
      'Someone in police uniform on a WhatsApp/Skype video call says my Aadhaar is in a drug parcel and I am under Digital Arrest!',
    userPromptTe:
      'WhatsApp/Skype వీడియో కాల్‌లో పోలీస్ యూనిఫామ్ వేసుకుని నా ఆధార్ డ్రగ్స్ పార్శిల్‌లో ఉందని, డిజిటల్ అరెస్ట్ చేశామని బెదిరిస్తున్నారు!',
    instruction: {
      titleEn: 'DIGITAL ARREST SCAM — IMMEDIATE SURVIVAL PROTOCOL',
      titleTe: 'డిజిటల్ అరెస్ట్ స్కామ్ — తక్షణ రక్షణ సూచనలు',
      urgencyBadge: 'CRITICAL INTERVENTION',
      realityCheckEn:
        'Indian Police, CBI, ED, and TRAI NEVER conduct "Digital Arrests" or Skype/WhatsApp interrogations or demand escrow transfers.',
      realityCheckTe:
        'భారత పోలీస్, CBI, ED లేదా TRAI ఎప్పుడూ WhatsApp/Skype లో "డిజిటల్ అరెస్ట్" చేయవు లేదా ఎస్క్రో డబ్బులు అడగవు.',
      questionsToAskEn: [
        'Why are you contacting me on WhatsApp/Skype video instead of issuing a formal written notice from a local police station?',
        'What is your official IPS/badge ID, station landline number, and FIR number so I can verify with the station directly?',
        'Why are you telling me not to disconnect or inform my family? (Real officers never demand secrecy.)',
      ],
      questionsToAskTe: [
        'స్థానిక పోలీస్ స్టేషన్ నుండి లిఖితపూర్వక నోటీసు ఇవ్వకుండా WhatsApp/Skype వీడియో కాల్‌లో ఎందుకు మాట్లాడుతున్నారు?',
        'మీ అధికారిక బ్యాడ్జ్ ID, స్టేషన్ ల్యాండ్‌లైన్ నంబర్ మరియు FIR నంబర్ చెప్పండి — నేను నేరుగా స్టేషన్‌లో నిర్ధారించుకుంటాను.',
        'కాల్ కట్ చేయవద్దని, కుటుంబ సభ్యులకు చెప్పవద్దని ఎందుకు ఒత్తిడి చేస్తున్నారు?',
      ],
      stepsEn: [
        'HANG UP IMMEDIATELY. Indian Law (CBI, ED, Police, TRAI, RBI) NEVER conducts "Digital Arrest" or interrogation over WhatsApp/Skype video calls.',
        'Take 2 screenshots of the caller’s face, phone number, and any forged warrant document before blocking.',
        'Do NOT transfer even ₹1 for "RBI verification", "escrow clearance", or "bail".',
        'Call a trusted family member right now or click "Trigger Family SOS Alert" below so you are not isolated.',
        'If any money was transferred, dial 1930 immediately (Golden Hour freeze) and file on cybercrime.gov.in.',
      ],
      stepsTe: [
        'తక్షణమే కాల్ కట్ చేయండి. భారత చట్టం ప్రకారం CBI, ED, పోలీసులు లేదా TRAI ఎప్పుడూ WhatsApp/Skype వీడియో కాల్‌లో "డిజిటల్ అరెస్ట్" చేయరు.',
        'బ్లాక్ చేసే ముందు కాలర్ ముఖం, ఫోన్ నంబర్ మరియు వారు చూపిన నకిలీ వారెంట్ స్క్రీన్‌షాట్ తీసుకోండి.',
        '"RBI వెరిఫికేషన్" లేదా "ఎస్క్రో క్లియరెన్స్" పేరుతో ఒక్క రూపాయి కూడా ట్రాన్స్‌ఫర్ చేయవద్దు.',
        'వెంటనే మీ కుటుంబ సభ్యులకు ఫోన్ చేయండి లేదా కింద ఉన్న "Trigger Family SOS Alert" నొక్కండి — ఒంటరిగా భయపడకండి.',
        'డబ్బు పంపినట్లయితే వెంటనే 1930 కి కాల్ చేసి cybercrime.gov.in లో ఫిర్యాదు నమోదు చేయండి.',
      ],
      endOfCallActionsEn: [
        'Decide right after hanging up: Do not answer repeat video calls or transfer a single rupee.',
        'Independently verify: Contact your nearest local police station or check cybercrime.gov.in.',
        'Preserve evidence: Save caller numbers, screenshots, and UPI IDs in the KavachNet Evidence Vault.',
        'Escalate: Trigger Family SOS Alert, report on Chakshu (sancharsaathi.gov.in), and dial 1930 if money was lost.',
      ],
      endOfCallActionsTe: [
        'కాల్ కట్ చేసిన వెంటనే: మళ్ళీ వచ్చే వీడియో కాల్స్ ఎత్తవద్దు, ఒక్క రూపాయి కూడా పంపవద్దు.',
        'స్వతంత్రంగా నిర్ధారించుకోండి: సమీప పోలీస్ స్టేషన్ లేదా cybercrime.gov.in ద్వారా తనిఖీ చేయండి.',
        'సాక్ష్యం సేవ్ చేయండి: కాలర్ నంబర్, స్క్రీన్‌షాట్లు మరియు UPI ID ను KavachNet Evidence Vault లో భద్రపరచండి.',
        'అధికారిక ఫిర్యాదు: Family SOS నొక్కండి, Chakshu లో రిపోర్ట్ చేయండి, డబ్బు పోతే 1930 కు కాల్ చేయండి.',
      ],
      neverDoEn: [
        'Never stay on the video call out of fear or show your Aadhaar/PAN/bank balance on camera.',
        'Never keep the call secret from your family — isolation is the scammer’s primary weapon.',
      ],
      neverDoTe: [
        'భయంతో వీడియో కాల్‌లో కొనసాగవద్దు; కెమెరాలో మీ ఆధార్, పాన్ లేదా బ్యాంక్ బ్యాలెన్స్ చూపించవద్దు.',
        'ఈ కాల్ గురించి కుటుంబ సభ్యులకు చెప్పకుండా దాచవద్దు — మిమ్మల్ని ఒంటరిగా ఉంచడమే స్కామర్ల ప్రధాన వ్యూహం.',
      ],
      legalNoteEn:
        'Advisory: MHA & I4C have officially clarified that "Digital Arrest" does not exist in the Bharatiya Nagarik Suraksha Sanhita (BNSS).',
      legalNoteTe:
        'చట్టపరమైన సమాచారం: భారత హోం మంత్రిత్వ శాఖ (MHA / I4C) ప్రకారం భారత చట్టంలో "డిజిటల్ అరెస్ట్" అనే ప్రక్రియ అసలు లేదు.',
    },
  },
  {
    id: 'qr-receive',
    chipLabel: 'Asked to scan QR to receive money',
    chipLabelTe: 'డబ్బు రావడానికి QR స్కాన్ చేయమంటున్నారు',
    userPrompt:
      'A buyer on OLX/Facebook Marketplace sent me a QR code and says scanning it and entering my UPI PIN will deposit money into my account.',
    userPromptTe:
      'OLX లో కొనుగోలుదారు QR కోడ్ పంపి, డబ్బు రావాలంటే QR స్కాన్ చేసి UPI పిన్ ఎంటర్ చేయమంటున్నారు.',
    instruction: {
      titleEn: 'UPI QR DEBIT TRAP — DO NOT ENTER YOUR UPI PIN',
      titleTe: 'UPI QR కోడ్ మోసం — మీ UPI పిన్ ఎంటర్ చేయవద్దు',
      urgencyBadge: 'CRITICAL INTERVENTION',
      realityCheckEn:
        'You NEVER need to scan a QR code or enter your UPI PIN to receive money—UPI PINs only authorize debits.',
      realityCheckTe:
        'డబ్బు రావడానికి QR కోడ్ స్కాన్ చేయడం లేదా UPI పిన్ ఎంటర్ చేయడం ఎప్పుడూ అవసరం లేదు — పిన్ డబ్బు కట్ చేయడానికి మాత్రమే.',
      questionsToAskEn: [
        'Why do I need to scan a QR code or enter my UPI PIN when money is supposed to come TO me?',
        'Why can’t you send the money directly to my public UPI ID or bank account number?',
      ],
      questionsToAskTe: [
        'నాకు డబ్బు రావాలంటే నేను QR కోడ్ స్కాన్ చేసి UPI పిన్ ఎందుకు ఎంటర్ చేయాలి?',
        'మీరు నేరుగా నా UPI ID కి లేదా బ్యాంక్ ఖాతాకు ఎందుకు పంపలేరు?',
      ],
      stepsEn: [
        'STOP IMMEDIATELY. You NEVER need to scan a QR code or enter a UPI PIN to RECEIVE money.',
        'Entering your UPI PIN authorizes money to LEAVE your bank account, not enter it.',
        'Reject any pending "Collect Request" inside PhonePe, GPay, or Paytm and mark the sender as Spam.',
        'Share only your public UPI ID or show YOUR own receive QR if you want someone to pay you.',
        'Save the chat and QR image in the KavachNet Evidence Vault and block the buyer.',
      ],
      stepsTe: [
        'వెంటనే ఆపండి. మీ ఖాతాలోకి డబ్బు రావడానికి QR కోడ్ స్కాన్ చేయడం లేదా UPI పిన్ ఎంటర్ చేయడం ఎప్పటికీ అవసరం లేదు.',
        'మీరు UPI పిన్ ఎంటర్ చేస్తే మీ ఖాతా నుండి డబ్బు కట్ అవుతుంది తప్ప జమ కాదు.',
        'PhonePe, GPay లేదా Paytm లో వచ్చిన "Collect Request" ను వెంటనే Decline చేసి స్పామ్‌గా రిపోర్ట్ చేయండి.',
        'డబ్బు రావాలంటే అవతలి వారికి మీ UPI ID ఇవ్వండి లేదా మీ రిసీవ్ QR చూపించండి — వారి QR స్కాన్ చేయవద్దు.',
        'చాట్ మరియు QR చిత్రాన్ని KavachNet Evidence Vault లో సేవ్ చేసి ఆ వ్యక్తిని బ్లాక్ చేయండి.',
      ],
      endOfCallActionsEn: [
        'Decide immediately: Do not enter your UPI PIN or approve any Collect Request.',
        'Verify ledger: Open your bank app directly to check actual balance rather than trusting screenshots.',
        'Preserve & escalate: Save the QR/chat in the Evidence Vault, block the buyer, and dial 1930 if debited.',
      ],
      endOfCallActionsTe: [
        'వెంటనే ఆపండి: UPI పిన్ ఎంటర్ చేయవద్దు, Collect Request లను Decline చేయండి.',
        'బ్యాంక్ యాప్ తనిఖీ: స్క్రీన్‌షాట్లను నమ్మకుండా మీ బ్యాంక్ యాప్‌లో నిజమైన బ్యాలెన్స్ చూడండి.',
        'సేవ్ & ఫిర్యాదు: QR మరియు చాట్‌ను Evidence Vault లో సేవ్ చేసి, డబ్బు కట్ అయితే 1930 కు కాల్ చేయండి.',
      ],
      neverDoEn: [
        'Never enter your 4 or 6-digit UPI PIN to claim cashback, lottery, or buyer advance.',
        'Never click "Pay" even if the message says "Receive ₹5,000" in the remarks field.',
      ],
      neverDoTe: [
        'క్యాష్‌బ్యాక్, లాటరీ లేదా అడ్వాన్స్ డబ్బు వస్తుందని నమ్మి ఎప్పుడూ UPI పిన్ ఎంటర్ చేయవద్దు.',
        'రిమార్క్స్‌లో "Receive ₹5,000" అని రాసి ఉన్నా "Pay" బటన్ నొక్కవద్దు.',
      ],
      legalNoteEn:
        'NPCI Rule: UPI PIN is strictly a debit authorization credential; zero PIN input is required for incoming credits.',
      legalNoteTe:
        'NPCI నియమం: ఖాతా నుండి డబ్బు పంపడానికి మాత్రమే UPI పిన్ అవసరం; డబ్బు రావడానికి పిన్ అవసరం లేదు.',
    },
  },
  {
    id: 'anydesk',
    chipLabel: 'Asked for screen-sharing app AnyDesk',
    chipLabelTe: 'AnyDesk స్క్రీన్ షేరింగ్ యాప్ వేసుకోమంటున్నారు',
    userPrompt:
      'Someone claiming to be bank customer care / courier support asked me to install AnyDesk or TeamViewer QuickSupport and share a 9-digit code.',
    userPromptTe:
      'బ్యాంక్ కస్టమర్ కేర్ అని చెప్పి AnyDesk / TeamViewer ఇన్‌స్టాల్ చేసి 9-అంకెల కోడ్ చెప్పమంటున్నారు.',
    instruction: {
      titleEn: 'REMOTE ACCESS HIJACK — UNINSTALL & LOCK BANKING',
      titleTe: 'స్క్రీన్ షేరింగ్ మోసం — వెంటనే యాప్ తొలగించండి',
      urgencyBadge: 'HIGH ALERT',
      realityCheckEn:
        'Banks, couriers, and customer support NEVER ask customers to install AnyDesk, TeamViewer, or WhatsApp .apk files.',
      realityCheckTe:
        'ఏ బ్యాంక్ లేదా కొరియర్ సంస్థ కూడా KYC/రీఫండ్ కోసం AnyDesk, TeamViewer లేదా .apk ఫైల్స్ ఇన్‌స్టాల్ చేయమని అడగదు.',
      questionsToAskEn: [
        'What is your official toll-free number listed on the back of my card or official website so I can call back there?',
        'Why do you need remote access to my phone screen just to process a KYC update or refund?',
      ],
      questionsToAskTe: [
        'మీ బ్యాంక్ అధికారిక వెబ్‌సైట్ లేదా కార్డ్ వెనుక ఉన్న టోల్-ఫ్రీ నంబర్ చెప్పండి — నేను అక్కడికి కాల్ చేస్తాను.',
        'KYC లేదా రీఫండ్ కోసం నా ఫోన్ స్క్రీన్ షేరింగ్ యాప్ ఎందుకు ఇన్‌స్టాల్ చేయాలి?',
      ],
      stepsEn: [
        'DO NOT share the 9-digit AnyDesk / TeamViewer / RustDesk code. If already installed, turn OFF Mobile Data & Wi-Fi immediately.',
        'Uninstall AnyDesk, TeamViewer QuickSupport, or any unknown `.apk` installed via WhatsApp/Telegram.',
        'If they saw your screen while you opened GPay/SBI YONO/SMS, call your bank’s official toll-free number to freeze netbanking & debit cards.',
        'Change your UPI PIN and NetBanking passwords from a different trusted device.',
        'Report the caller number on Chakshu (sancharsaathi.gov.in) and dial 1930 if any unauthorized debit occurred.',
      ],
      stepsTe: [
        '9-అంకెల AnyDesk / TeamViewer కోడ్ అస్సలు షేర్ చేయవద్దు. ఇప్పటికే ఇన్‌స్టాల్ చేసి ఉంటే వెంటనే Mobile Data & Wi-Fi ఆఫ్ చేయండి.',
        'AnyDesk, TeamViewer లేదా WhatsApp ద్వారా పంపిన ఏదైనా `.apk` ఫైల్‌ను వెంటనే Uninstall చేయండి.',
        'వారు మీ స్క్రీన్ చూస్తుండగా మీరు బ్యాంక్ యాప్ లేదా SMS OTP ఓపెన్ చేసి ఉంటే, వెంటనే మీ బ్యాంక్ అధికారిక నంబర్‌కు కాల్ చేసి ఖాతాను తాత్కాలికంగా ఫ్రీజ్ చేయించండి.',
        'వేరే సురక్షితమైన ఫోన్ నుండి మీ UPI పిన్ మరియు నెట్‌బ్యాంకింగ్ పాస్‌వర్డ్‌లను మార్చండి.',
        'డబ్బు పోయినట్లయితే 1930 కి కాల్ చేసి, sancharsaathi.gov.in (Chakshu) లో రిపోర్ట్ చేయండి.',
      ],
      endOfCallActionsEn: [
        'Disconnect & uninstall: Cut internet briefly if AnyDesk was connected, then uninstall the remote app immediately.',
        'Verify & secure: Call your bank on its official number and rotate UPI PIN / NetBanking password from a clean device.',
        'Preserve & escalate: Save the caller number in Evidence Vault, report on Chakshu, and dial 1930 if unauthorized debit occurred.',
      ],
      endOfCallActionsTe: [
        'డిస్‌కనెక్ట్ & తొలగింపు: వెంటనే ఇంటర్నెట్ ఆఫ్ చేసి AnyDesk/తెలియని .apk యాప్‌ను Uninstall చేయండి.',
        'ఖాతా భద్రత: బ్యాంక్ అధికారిక నంబర్‌కు కాల్ చేసి UPI పిన్ / నెట్‌బ్యాంకింగ్ పాస్‌వర్డ్ మార్చండి.',
        'సేవ్ & ఫిర్యాదు: నంబర్‌ను Evidence Vault లో సేవ్ చేసి, Chakshu లో రిపోర్ట్ చేయండి / 1930 కు కాల్ చేయండి.',
      ],
      neverDoEn: [
        'Never install `.apk` files sent on WhatsApp (e.g., "RTO_Challan.apk", "SBI_KYC.apk").',
        'Never read out SMS OTPs or allow Accessibility Permissions to unknown apps.',
      ],
      neverDoTe: [
        'WhatsApp లో వచ్చే `.apk` ఫైల్స్ (ఉదా: RTO_Challan.apk, SBI_KYC.apk) ఎప్పుడూ ఇన్‌స్టాల్ చేయవద్దు.',
        'SMS OTP లను ఎవరికీ చెప్పవద్దు మరియు తెలియని యాప్‌లకు Accessibility Permission ఇవ్వవద్దు.',
      ],
      legalNoteEn:
        'RBI Advisory: No bank or courier company ever asks customers to install remote desktop apps for KYC or refunds.',
      legalNoteTe:
        'RBI హెచ్చరిక: ఏ బ్యాంక్ లేదా కొరియర్ సంస్థ కూడా KYC లేదా రీఫండ్ కోసం స్క్రీన్-షేరింగ్ యాప్ ఇన్‌స్టాల్ చేయమని అడగదు.',
    },
  },
  {
    id: 'group-internship',
    chipLabel: 'Asked to join group / bring friends for internship',
    chipLabelTe: 'ఇంటర్న్‌షిప్ కోసం గ్రూప్‌లో చేరమని / ఫ్రెండ్స్‌ను పిలవమంటున్నారు',
    userPrompt:
      'A caller asked me to join an unknown WhatsApp group for an internship on a first-come-first-served basis and bring friends along.',
    userPromptTe:
      'ఒక కాలర్ first-come-first-served ఇంటర్న్‌షిప్ కోసం WhatsApp గ్రూప్‌లో చేరమని, ఫ్రెండ్స్‌ను కూడా తీసుకురమ్మని అంటున్నారు.',
    instruction: {
      titleEn: 'UNKNOWN GROUP / INVITE / TASK CALL — VERIFICATION CHECKLIST',
      titleTe: 'తెలియని గ్రూప్ / ఇన్వైట్ / టాస్క్ కాల్ — తనిఖీ సూచనలు',
      urgencyBadge: 'HIGH ALERT',
      realityCheckEn:
        'Genuine companies & campus placement cells do not recruit via "bring-friends / first-come-first-served" WhatsApp/Telegram groups or charge registration fees.',
      realityCheckTe:
        'నిజమైన కంపెనీలు మరియు కాలేజ్ ప్లేస్‌మెంట్ సెల్స్ "ఫ్రెండ్స్‌ను తీసుకురండి / first-come-first-served" WhatsApp గ్రూప్‌ల ద్వారా లేదా ఫీజులు అడిగి నియామకాలు చేయవు.',
      questionsToAskEn: [
        'What is your full name, official @company.com email, and corporate CIN/GST registration number?',
        'Why does a legitimate internship require joining an informal WhatsApp/Telegram group, bringing friends, or rushing first-come-first-served?',
        'Can you route this internship offer through our college placement cell or your official company careers portal?',
        'Is there any registration, training, laptop, or security deposit fee? (If yes, hang up immediately.)',
      ],
      questionsToAskTe: [
        'మీ పూర్తి పేరు, అధికారిక @company.com ఇమెయిల్ మరియు కంపెనీ CIN/GST నంబర్ ఏమిటి?',
        'నిజమైన ఇంటర్న్‌షిప్ కోసం అనధికారిక WhatsApp/Telegram గ్రూప్‌లో చేరడం, ఫ్రెండ్స్‌ను పిలవడం ఎందుకు అవసరం?',
        'ఈ ఆఫర్‌ను మా కాలేజ్ ప్లేస్‌మెంట్ సెల్ లేదా మీ అధికారిక వెబ్‌సైట్ ద్వారా పంపగలరా?',
        'ఎప్పుడైనా రిజిస్ట్రేషన్, ట్రైనింగ్ లేదా డిపాజిట్ ఫీజు కట్టాలా? (అవునంటే వెంటనే కాల్ కట్ చేయండి.)',
      ],
      stepsEn: [
        'Verify the caller and company independently through an official careers portal or your college placement cell before joining any group.',
        'Keep your WhatsApp Group Privacy set to "My Contacts" and avoid sharing Aadhaar, PAN, or personal details in group chats.',
        'Leave/report the group immediately if anyone mentions "prepaid tasks", "registration fees", or "laptop deposits".',
      ],
      stepsTe: [
        'ఏ గ్రూప్‌లోనూ చేరే ముందు కంపెనీ అధికారిక వెబ్‌సైట్ లేదా కాలేజ్ ప్లేస్‌మెంట్ సెల్ ద్వారా స్వతంత్రంగా నిర్ధారించుకోండి.',
        'WhatsApp Group Privacy ను "My Contacts" లో ఉంచండి; గ్రూప్‌లో ఆధార్, పాన్ లేదా వ్యక్తిగత వివరాలు షేర్ చేయవద్దు.',
        'ఎవరైనా "ప్రీపెయిడ్ టాస్క్‌లు", "రిజిస్ట్రేషన్ ఫీజు" లేదా "డిపాజిట్" అడిగితే వెంటనే గ్రూప్ నుండి బయటకు వచ్చి రిపోర్ట్ చేయండి.',
      ],
      endOfCallActionsEn: [
        'Decide right after hanging up: Do not join unverified groups, invite friends, or pay any upfront fee.',
        'Independently verify: Confirm the company domain, recruiter LinkedIn/email, or campus placement notice.',
        'Preserve evidence: Screenshot the caller number, group link, and chat in the KavachNet Evidence Vault.',
        'Escalate if needed: Report spam recruiters on Chakshu (sancharsaathi.gov.in) and dial 1930 if money was transferred.',
      ],
      endOfCallActionsTe: [
        'కాల్ తర్వాత నిర్ణయం: ధృవీకరించని గ్రూపుల్లో చేరవద్దు, ఫ్రెండ్స్‌ను ఇన్వైట్ చేయవద్దు, డబ్బు కట్టవద్దు.',
        'స్వతంత్ర తనిఖీ: కంపెనీ అధికారిక వెబ్‌సైట్ లేదా కాలేజ్ ప్లేస్‌మెంట్ సెల్‌ను సంప్రదించండి.',
        'సాక్ష్యం సేవ్: కాలర్ నంబర్ మరియు గ్రూప్ లింక్‌ను Evidence Vault లో సేవ్ చేయండి.',
        'రిపోర్ట్ చేయండి: మోసపూరిత కాల్స్ అయితే Chakshu లో రిపోర్ట్ చేసి, డబ్బు పోతే 1930 కు కాల్ చేయండి.',
      ],
      neverDoEn: [
        'Never pay registration, training, or "refundable deposit" fees for an internship or job offer.',
        'Never forward unverified group invite links to classmates or friends.',
      ],
      neverDoTe: [
        'ఉద్యోగం లేదా ఇంటర్న్‌షిప్ కోసం రిజిస్ట్రేషన్, ట్రైనింగ్ లేదా డిపాజిట్ ఫీజులు అస్సలు కట్టవద్దు.',
        'ధృవీకరించని గ్రూప్ ఇన్వైట్ లింక్‌లను మీ స్నేహితులకు ఫార్వర్డ్ చేయవద్దు.',
      ],
      legalNoteEn:
        'Verification Advisory: Unsolicited group invites with "bring-friends" or urgency hooks are common entry points for task/internship scams.',
      legalNoteTe:
        'సూచన: "ఫ్రెండ్స్‌ను పిలవండి" మరియు తొందరపాటు షరతులతో వచ్చే గ్రూప్ ఇన్వైట్‌లు తరచుగా టాస్క్/ఇంటర్న్‌షిప్ మోసాలకు దారితీస్తాయి.',
    },
  },
];
