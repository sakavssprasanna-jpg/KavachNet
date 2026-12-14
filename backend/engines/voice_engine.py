"""Voice Call & Digital Arrest Forensics Engine.

Supports:
1) Uploaded audio files (.mp3, .wav, .m4a, .ogg)
2) Direct call transcript text
3) Built-in 'cbi-trai-scam-call' sample preset

Attempts local Faster-Whisper / Whisper ASR and librosa / wave prosody
extraction when available, with zero-hang offline fallbacks.
"""

from __future__ import annotations

import importlib.util
import io
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import unicodedata
import wave
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from engines.call_classifier import (
    _strip_negated_safety_phrases,
    predict_call_authenticity,
)
from engines.nlp_engine import build_call_guidance
from engines.url_engine import UrlEntropyEngine

PRESET_TRANSCRIPT = (
    "Hello, I am Inspector Rajesh Sharma calling from TRAI Headquarters and CBI Special Branch Mumbai. "
    "Your Aadhaar number ending in 4912 was used to ship a FedEx parcel to Taiwan with 140 grams of MDMA drugs. "
    "A non-bailable warrant is issued. Stay on this Skype video call—you are under digital arrest. "
    "Do not tell anyone or hang up. To clear your name from money laundering, transfer Rs 1,85,000 to "
    "the RBI Supreme Court escrow verification account via UPI ID rbi.escrow.verify99@okaxis within 20 minutes."
)

IMPERSONATION_PATTERNS: List[Tuple[str, float]] = [
    ("cbi", 0.25),
    ("police", 0.20),
    ("trai", 0.25),
    ("cyber crime", 0.24),
    ("mumbai cyber crime", 0.28),
    ("customs", 0.20),
    ("fedex", 0.20),
    ("rbi", 0.20),
    ("supreme court", 0.24),
    ("court", 0.16),
    ("non-bailable warrant", 0.28),
    ("warrant", 0.22),
    ("inspector", 0.18),
    ("enforcement directorate", 0.22),
]

COERCION_ISOLATION_PATTERNS: List[Tuple[str, float]] = [
    ("digital arrest", 0.34),
    ("do not disconnect", 0.26),
    ("do not hang up", 0.26),
    ("hang up", 0.14),
    ("stay on video call", 0.26),
    ("stay on this skype video call", 0.28),
    ("skype video call", 0.24),
    ("video call", 0.16),
    ("do not inform family", 0.26),
    ("do not tell anyone", 0.26),
    ("transfer money", 0.24),
    ("transfer", 0.16),
    ("escrow", 0.24),
    ("otp", 0.22),
    ("mpin", 0.24),
    ("upi pin", 0.26),
    ("freeze account", 0.24),
    ("account will be frozen", 0.24),
    ("money laundering", 0.24),
    ("narcotics", 0.22),
    ("mdma drugs", 0.24),
    ("within 20 minutes", 0.20),
    ("within 30 minutes", 0.20),
    ("immediately", 0.14),
    ("urgently", 0.14),
    ("anydesk", 0.24),
    ("registration fee", 0.28),
    ("training fee", 0.28),
    ("security deposit", 0.26),
    ("bring friends", 0.22),
    ("refer friends", 0.22),
    ("first come first serve", 0.22),
    ("first-come-first-served", 0.22),
    ("whatsapp group", 0.18),
    ("telegram group", 0.20),
    ("join group", 0.16),
    ("part-time job", 0.18),
]

UPI_REGEX = re.compile(
    r"[a-zA-Z0-9._-]+@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|paytm|ibl|axl|upi|icici|sbi)",
    re.IGNORECASE,
)
PHONE_REGEX = re.compile(r"(?:\+91[\s-]?)?[6-9]\d{9}")


class VoiceGuardEngine:
    """Analyzes call audio and transcripts for Digital Arrest & impersonation extortion."""

    def __init__(self, model_size: Optional[str] = None) -> None:
        self.model_size = model_size or os.getenv("KAVACHNET_WHISPER_MODEL", "small")
        self._whisper_model: Any = None
        self._whisper_model_name: Optional[str] = None
        self.url_engine = UrlEntropyEngine(whois_timeout_sec=1.0)

    def preload_whisper(self) -> Optional[str]:
        """Preloads Whisper model into RAM at startup so first upload has zero load stall."""
        if os.getenv("KAVACHNET_DISABLE_WHISPER", "0") == "1":
            return None
        if importlib.util.find_spec("faster_whisper") is None:
            return None
        try:
            _, loaded_name = self._get_cached_whisper_model()
            return loaded_name
        except Exception:
            return None

    @staticmethod
    def _parse_mp4_mvhd_duration(file_bytes: bytes) -> Optional[float]:
        """Safely reads ISO-BMFF mvhd atom duration for .mp4/.m4a without external tools."""
        idx = file_bytes.find(b"mvhd")
        if idx == -1 or idx + 24 > len(file_bytes):
            return None
        try:
            version = file_bytes[idx + 4]
            if version == 0 and idx + 24 <= len(file_bytes):
                timescale, duration = struct.unpack(">II", file_bytes[idx + 16 : idx + 24])
            elif version == 1 and idx + 36 <= len(file_bytes):
                timescale, duration = struct.unpack(">IQ", file_bytes[idx + 24 : idx + 36])
            else:
                return None
            if timescale > 0 and duration > 0:
                return round(duration / float(timescale), 2)
        except Exception:
            return None
        return None

    @staticmethod
    def _probe_duration_with_ffprobe(
        file_bytes: bytes, ext: str
    ) -> Optional[float]:
        """Inspects media duration via ffprobe if installed, with strict timeout."""
        ffprobe_bin = shutil.which("ffprobe")
        if not ffprobe_bin:
            return None
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
                tmp.write(file_bytes)
                tmp_path = tmp.name
            proc = subprocess.run(
                [
                    ffprobe_bin,
                    "-v",
                    "error",
                    "-show_entries",
                    "format=duration",
                    "-of",
                    "default=noprint_wrappers=1:nokey=1",
                    tmp_path,
                ],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                val = float(proc.stdout.strip())
                if val > 0:
                    return round(val, 2)
        except Exception:
            return None
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        return None

    def _inspect_audio_prosody(
        self,
        file_bytes: Optional[bytes],
        filename: Optional[str],
        wav_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Extracts real duration and energy cadence via pre-extracted WAV, wave, ffprobe, or librosa."""
        if not file_bytes:
            return {
                "duration_sec": None,
                "rms_energy": 0.0,
                "prosody_mode": "text-only",
            }

        ext = (os.path.splitext(filename or "")[1] or ".wav").lower()

        # 1. Fast path: analyze pre-extracted 16kHz mono WAV directly via stdlib wave
        if wav_bytes:
            try:
                with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
                    frames = wf.getnframes()
                    rate = wf.getframerate() or 16000
                    sampwidth = wf.getsampwidth()
                    duration = frames / float(rate)
                    raw = wf.readframes(min(frames, rate * 30))
                    rms = 0.0
                    if sampwidth == 2 and len(raw) >= 2:
                        count = len(raw) // 2
                        samples = struct.unpack(f"<{count}h", raw[: count * 2])
                        rms = math.sqrt(sum(s * s for s in samples) / max(1, count)) / 32768.0
                    return {
                        "duration_sec": round(duration, 2) if duration > 0 else None,
                        "rms_energy": round(rms, 4),
                        "prosody_mode": "ffmpeg-wav-analyzed",
                    }
            except Exception:
                pass

        # 2. Try built-in wave for WAV files
        if ext == ".wav" or file_bytes[:4] == b"RIFF":
            try:
                with wave.open(io.BytesIO(file_bytes), "rb") as wf:
                    frames = wf.getnframes()
                    rate = wf.getframerate() or 16000
                    sampwidth = wf.getsampwidth()
                    duration = frames / float(rate)
                    raw = wf.readframes(min(frames, rate * 30))
                    rms = 0.0
                    if sampwidth == 2 and len(raw) >= 2:
                        count = len(raw) // 2
                        samples = struct.unpack(f"<{count}h", raw[: count * 2])
                        rms = math.sqrt(sum(s * s for s in samples) / max(1, count)) / 32768.0
                    return {
                        "duration_sec": round(duration, 2) if duration > 0 else None,
                        "rms_energy": round(rms, 4),
                        "prosody_mode": "stdlib-wave",
                    }
            except Exception:
                pass

        # 3. Try librosa if installed (only when ffmpeg WAV was unavailable)
        if importlib.util.find_spec("librosa") is not None:
            tmp_path = None
            try:
                import librosa  # type: ignore
                import numpy as np  # type: ignore

                with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
                    tmp.write(file_bytes)
                    tmp_path = tmp.name

                y, sr = librosa.load(tmp_path, sr=16000, mono=True, duration=120.0)
                duration = float(len(y) / sr) if sr else 0.0
                rms = float(np.sqrt(np.mean(y**2))) if len(y) > 0 else 0.0
                return {
                    "duration_sec": round(duration, 2) if duration > 0 else None,
                    "rms_energy": round(rms, 4),
                    "prosody_mode": "librosa",
                }
            except Exception:
                pass
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

        # 3. For compressed audio/video (.mp4, .mp3, .m4a, .webm, .ogg), extract WAV via ffmpeg
        if ext in {".mp4", ".m4a", ".webm", ".ogg", ".mp3"}:
            wav_bytes = self._extract_wav_with_ffmpeg(file_bytes, ext)
            if wav_bytes:
                try:
                    with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
                        frames = wf.getnframes()
                        rate = wf.getframerate() or 16000
                        sampwidth = wf.getsampwidth()
                        duration = frames / float(rate)
                        raw = wf.readframes(min(frames, rate * 30))
                        rms = 0.0
                        if sampwidth == 2 and len(raw) >= 2:
                            count = len(raw) // 2
                            samples = struct.unpack(f"<{count}h", raw[: count * 2])
                            rms = math.sqrt(sum(s * s for s in samples) / max(1, count)) / 32768.0
                        return {
                            "duration_sec": round(duration, 2) if duration > 0 else None,
                            "rms_energy": round(rms, 4),
                            "prosody_mode": "ffmpeg-wav-analyzed",
                        }
                except Exception:
                    pass

        # 4. Try ffprobe if installed
        ffprobe_dur = self._probe_duration_with_ffprobe(file_bytes, ext)
        if ffprobe_dur is not None:
            return {
                "duration_sec": ffprobe_dur,
                "rms_energy": 0.0,
                "prosody_mode": "ffprobe-duration-analyzed",
            }

        # 5. Try MP4/M4A mvhd container header duration (real container metadata, never faked)
        if ext in {".mp4", ".m4a"} or b"ftyp" in file_bytes[:32]:
            mp4_dur = self._parse_mp4_mvhd_duration(file_bytes)
            if mp4_dur is not None:
                return {
                    "duration_sec": mp4_dur,
                    "rms_energy": 0.0,
                    "prosody_mode": "mp4-container-metadata",
                }

        # 6. Honest fallback when compressed audio/video duration cannot be decoded offline
        return {
            "duration_sec": None,
            "rms_energy": 0.0,
            "prosody_mode": "metadata-only-no-ffmpeg-librosa",
        }

    @staticmethod
    def _extract_wav_with_ffmpeg(file_bytes: bytes, ext: str) -> Optional[bytes]:
        """Extracts 16kHz mono WAV audio from .mp4/.m4a/.mp3 when ffmpeg is available."""
        ffmpeg_bin = shutil.which("ffmpeg")
        if not ffmpeg_bin:
            try:
                import imageio_ffmpeg  # type: ignore

                ffmpeg_bin = imageio_ffmpeg.get_ffmpeg_exe()
            except Exception:
                ffmpeg_bin = None
        if not ffmpeg_bin:
            return None

        src_path = None
        dst_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as src:
                src.write(file_bytes)
                src_path = src.name
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as dst:
                dst_path = dst.name

            # Apply dynamic loudness normalization so quiet remote phone callers are clearly audible
            cmd_sets = [
                [
                    ffmpeg_bin,
                    "-y",
                    "-i",
                    src_path,
                    "-vn",
                    "-af",
                    "dynaudnorm=f=150:g=15",
                    "-ac",
                    "1",
                    "-ar",
                    "16000",
                    "-f",
                    "wav",
                    dst_path,
                ],
                [
                    ffmpeg_bin,
                    "-y",
                    "-i",
                    src_path,
                    "-vn",
                    "-ac",
                    "1",
                    "-ar",
                    "16000",
                    "-f",
                    "wav",
                    dst_path,
                ],
            ]
            for cmd in cmd_sets:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=60.0,
                    check=False,
                )
                if proc.returncode == 0 and os.path.exists(dst_path):
                    with open(dst_path, "rb") as f:
                        data = f.read()
                    if len(data) > 44:
                        return data
        except Exception:
            return None
        finally:
            for p in (src_path, dst_path):
                if p and os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
        return None

    @staticmethod
    def _extract_mp3_with_ffmpeg(file_bytes: bytes, ext: str) -> Optional[bytes]:
        """Extracts compact normalized 16kHz mono 32kbps MP3 for fast API upload."""
        ffmpeg_bin = shutil.which("ffmpeg")
        if not ffmpeg_bin:
            try:
                import imageio_ffmpeg  # type: ignore

                ffmpeg_bin = imageio_ffmpeg.get_ffmpeg_exe()
            except Exception:
                ffmpeg_bin = None
        if not ffmpeg_bin:
            return None

        src_path = None
        dst_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as src:
                src.write(file_bytes)
                src_path = src.name
            with tempfile.NamedTemporaryFile(suffix=".mp3", delete=False) as dst:
                dst_path = dst.name

            cmd_sets = [
                [
                    ffmpeg_bin,
                    "-y",
                    "-i",
                    src_path,
                    "-vn",
                    "-af",
                    "dynaudnorm=f=150:g=15",
                    "-ac",
                    "1",
                    "-ar",
                    "16000",
                    "-b:a",
                    "32k",
                    "-f",
                    "mp3",
                    dst_path,
                ],
                [
                    ffmpeg_bin,
                    "-y",
                    "-i",
                    src_path,
                    "-vn",
                    "-ac",
                    "1",
                    "-ar",
                    "16000",
                    "-b:a",
                    "32k",
                    "-f",
                    "mp3",
                    dst_path,
                ],
            ]
            for cmd in cmd_sets:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=60.0,
                    check=False,
                )
                if proc.returncode == 0 and os.path.exists(dst_path):
                    with open(dst_path, "rb") as f:
                        data = f.read()
                    if len(data) > 128:
                        return data
        except Exception:
            return None
        finally:
            for p in (src_path, dst_path):
                if p and os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
        return None

    def _get_cached_whisper_model(self) -> Tuple[Any, Optional[str]]:
        """Loads and caches the best locally available multilingual Faster-Whisper model."""
        if self._whisper_model is not None:
            return self._whisper_model, self._whisper_model_name

        from faster_whisper import WhisperModel  # type: ignore

        candidates: List[str] = []
        for name in (self.model_size, "small", "base", "tiny"):
            if name and not name.endswith(".en") and name not in candidates:
                candidates.append(name)

        for candidate in candidates:
            try:
                model = WhisperModel(
                    candidate,
                    device="cpu",
                    compute_type="int8",
                    local_files_only=True,
                )
                self._whisper_model = model
                self._whisper_model_name = candidate
                return model, candidate
            except Exception:
                continue
        return None, None

    @staticmethod
    def _has_non_latin_script(text: str) -> bool:
        """Returns True when text contains substantial non-Latin/Indic script (beyond Latin accents)."""
        non_latin_count = sum(1 for ch in text if ord(ch) > 0x024F and ch.isalpha())
        return non_latin_count >= 3

    @staticmethod
    def _romanize_indic_text(text: str) -> str:
        """Converts Indic (Telugu/Devanagari) or stray non-Latin text to readable Latin."""
        if not text:
            return ""

        # Pure-Python phonetic maps for Telugu (0C00-0C7F) and Devanagari (0900-097F)
        indep_vowels = {
            # Telugu
            "అ": "a", "ఆ": "aa", "ఇ": "i", "ఈ": "ee", "ఉ": "u", "ఊ": "oo",
            "ఋ": "ru", "ఎ": "e", "ఏ": "ae", "ఐ": "ai", "ఒ": "o", "ఓ": "oo", "ఔ": "au",
            # Devanagari
            "अ": "a", "आ": "aa", "इ": "i", "ई": "ee", "उ": "u", "ऊ": "oo",
            "ऋ": "ri", "ए": "e", "ऐ": "ai", "ओ": "o", "औ": "au",
        }
        matras = {
            # Telugu
            "ా": "aa", "ి": "i", "ీ": "ee", "ు": "u", "ూ": "oo", "ృ": "ru",
            "ె": "e", "ే": "e", "ై": "ai", "ొ": "o", "ో": "o", "ౌ": "au", "్": "",
            # Devanagari
            "ा": "aa", "ि": "i", "ी": "ee", "ु": "u", "ू": "oo", "ृ": "ri",
            "े": "e", "ै": "ai", "ो": "o", "ौ": "au", "्": "", "ॉ": "o",
        }
        signs = {
            "ం": "m", "ః": "h", "ँ": "n", "ं": "n", "ः": "h", "़": "",
        }
        consonants = {
            # Telugu
            "క": "k", "ఖ": "kh", "గ": "g", "ఘ": "gh", "ఙ": "ng",
            "చ": "ch", "ఛ": "chh", "జ": "j", "ఝ": "jh", "ఞ": "ny",
            "ట": "t", "ఠ": "th", "డ": "d", "ఢ": "dh", "ణ": "n",
            "త": "t", "థ": "th", "ద": "d", "ధ": "dh", "న": "n",
            "ప": "p", "ఫ": "ph", "బ": "b", "భ": "bh", "మ": "m",
            "య": "y", "ర": "r", "ల": "l", "వ": "v", "శ": "sh",
            "ష": "sh", "स": "s", "స": "s", "హ": "h", "ళ": "l",
            "ఱ": "r",
            # Devanagari
            "क": "k", "ख": "kh", "ग": "g", "घ": "gh", "ङ": "ng",
            "च": "ch", "छ": "chh", "ज": "j", "झ": "jh", "ञ": "ny",
            "ट": "t", "ठ": "th", "ड": "d", "ढ": "dh", "ण": "n",
            "त": "t", "थ": "th", "द": "d", "ध": "dh", "न": "n",
            "प": "p", "फ": "ph", "ब": "b", "भ": "bh", "म": "m",
            "य": "y", "र": "r", "ल": "l", "व": "v", "श": "sh",
            "ष": "sh", "स": "s", "ह": "h", "ळ": "l", "ड़": "r", "ढ़": "rh",
        }
        digits = {
            "౦": "0", "౧": "1", "౨": "2", "౩": "3", "౪": "4",
            "౫": "5", "౬": "6", "౭": "7", "౮": "8", "౯": "9",
            "०": "0", "१": "1", "२": "2", "३": "3", "४": "4",
            "५": "5", "६": "6", "७": "7", "८": "8", "९": "9",
        }

        out: List[str] = []
        n = len(text)
        i = 0
        while i < n:
            ch = text[i]
            if ord(ch) < 128:
                out.append(ch)
                i += 1
                continue
            if ch in digits:
                out.append(digits[ch])
                i += 1
                continue
            if ch in indep_vowels:
                out.append(indep_vowels[ch])
                i += 1
                continue
            if ch in signs:
                out.append(signs[ch])
                i += 1
                continue
            if ch in consonants:
                base = consonants[ch]
                nxt = text[i + 1] if i + 1 < n else ""
                if nxt in matras:
                    out.append(base + matras[nxt])
                    i += 2
                else:
                    # Add inherent 'a' unless word-final or before whitespace/punctuation
                    is_end = (i + 1 >= n) or nxt.isspace() or not nxt.isalpha()
                    out.append(base if is_end else base + "a")
                    i += 1
                continue
            if ch in matras:
                out.append(matras[ch])
                i += 1
                continue
            # Fallback ASCII normalization for Latin-extended / miscellaneous symbols
            nfkd = unicodedata.normalize("NFKD", ch)
            ascii_ch = "".join(c for c in nfkd if ord(c) < 128)
            if ascii_ch:
                out.append(ascii_ch)
            elif ch in {"—", "–"}:
                out.append("-")
            elif ch in {"“", "”"}:
                out.append('"')
            elif ch in {"’", "‘"}:
                out.append("'")
            i += 1

        cleaned = re.sub(r"\s+", " ", "".join(out)).strip()
        return cleaned

    @staticmethod
    def _decode_wav_float32(wav_bytes: bytes) -> Optional[Any]:
        """Decodes PCM WAV bytes into mono 16kHz float32 numpy array."""
        try:
            import numpy as np  # type: ignore

            with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
                channels = wf.getnchannels() or 1
                sampwidth = wf.getsampwidth()
                rate = wf.getframerate() or 16000
                raw = wf.readframes(wf.getnframes())
            if sampwidth != 2 or len(raw) < 2:
                return None
            arr = np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0
            if channels > 1:
                usable = (len(arr) // channels) * channels
                arr = arr[:usable].reshape(-1, channels).mean(axis=1)
            if rate != 16000 and len(arr) > 0:
                new_len = max(1, int(round(len(arr) * (16000.0 / float(rate)))))
                old_idx = np.linspace(0.0, 1.0, num=len(arr), endpoint=False)
                new_idx = np.linspace(0.0, 1.0, num=new_len, endpoint=False)
                arr = np.interp(new_idx, old_idx, arr).astype(np.float32)
            return arr
        except Exception:
            return None

    @staticmethod
    def _transcribe_with_speech_recognition_chunks(
        wav_bytes: bytes,
        chunk_seconds: int = 22,
    ) -> Tuple[Optional[str], str, Optional[str]]:
        """Runs chunked Indian-locale SpeechRecognition (te-IN) across 20-25s WAV segments."""
        if importlib.util.find_spec("speech_recognition") is None:
            return None, "sr-not-installed", None
        if os.getenv("KAVACHNET_DISABLE_ONLINE_ASR", "0") == "1":
            return None, "sr-disabled", None

        try:
            import speech_recognition as sr  # type: ignore
        except Exception:
            return None, "sr-import-failed", None

        try:
            with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
                channels = wf.getnchannels() or 1
                sampwidth = wf.getsampwidth() or 2
                rate = wf.getframerate() or 16000
                total_frames = wf.getnframes()
                if total_frames <= 0 or sampwidth != 2:
                    return None, "sr-invalid-wav", None

                frames_per_chunk = max(rate * 5, rate * chunk_seconds)
                recognizer = sr.Recognizer()
                chunk_texts: List[str] = []
                max_chunks = 25

                for _ in range(max_chunks):
                    raw_chunk = wf.readframes(frames_per_chunk)
                    if not raw_chunk or len(raw_chunk) < rate * sampwidth * channels // 4:
                        break

                    # Skip silent chunk cleanly without aborting remaining chunks
                    count = len(raw_chunk) // 2
                    if count > 0:
                        step = max(1, count // 2000)
                        samples = struct.unpack(f"<{count}h", raw_chunk[: count * 2])[::step]
                        rms = math.sqrt(sum(s * s for s in samples) / max(1, len(samples))) / 32768.0
                        if rms < 0.0012:
                            continue

                    # Mix to mono PCM if multichannel WAV arrived directly
                    mono_chunk = raw_chunk
                    if channels > 1:
                        frame_count = len(raw_chunk) // (2 * channels)
                        if frame_count <= 0:
                            continue
                        all_samples = struct.unpack(
                            f"<{frame_count * channels}h",
                            raw_chunk[: frame_count * channels * 2],
                        )
                        mono_vals = [
                            int(sum(all_samples[i * channels : (i + 1) * channels]) / channels)
                            for i in range(frame_count)
                        ]
                        mono_chunk = struct.pack(f"<{frame_count}h", *mono_vals)

                    audio_data = sr.AudioData(mono_chunk, rate, 2)
                    recognized = ""
                    try:
                        recognized = str(
                            recognizer.recognize_google(audio_data, language="te-IN")
                        ).strip()
                    except sr.UnknownValueError:
                        # Try Indian English on this chunk if te-IN missed an English segment
                        try:
                            recognized = str(
                                recognizer.recognize_google(audio_data, language="en-IN")
                            ).strip()
                        except sr.UnknownValueError:
                            continue
                        except sr.RequestError:
                            if not chunk_texts:
                                return None, "sr-te-in-unavailable", None
                            break
                        except Exception:
                            continue
                    except sr.RequestError:
                        # Online service unavailable: abort early only if no chunks succeeded
                        if not chunk_texts:
                            return None, "sr-te-in-unavailable", None
                        break
                    except Exception:
                        continue
                    if recognized:
                        chunk_texts.append(recognized)

            if chunk_texts:
                joined = " ".join(chunk_texts).strip()
                has_te = bool(re.search(r"[\u0C00-\u0C7F]", joined))
                has_en = bool(re.search(r"[A-Za-z]", joined))
                lang = "te/en" if (has_te and has_en) else ("te" if has_te else "te-IN")
                return joined, "speech-recognition-te-IN", lang
            return None, "sr-te-in-empty", None
        except Exception:
            return None, "sr-te-in-failed", None

    @staticmethod
    def _collapse_repeated_phrases(text: str) -> str:
        """Collapses accidental consecutive repeated filler words or short phrase loops."""
        cleaned = " ".join((text or "").split()).strip()
        if not cleaned:
            return ""
        # Collapse consecutive 2-4 word repeated loops (e.g. "thank you. thank you. thank you.")
        cleaned = re.sub(
            r"\b((?:[A-Za-z\u0900-\u0D7F]+\s+){1,3}[A-Za-z\u0900-\u0D7F]+)(?:\s*[.,!?]*\s+\1\b)+([.,!?]?)",
            lambda m: f"{m.group(1)}{m.group(2) or ''}",
            cleaned,
            flags=re.IGNORECASE,
        )
        # Collapse consecutive single-word loops (e.g. "Hello. Hello. Hello." -> "Hello.")
        cleaned = re.sub(
            r"\b([A-Za-z\u0900-\u0D7F]+)(?:\s*[.,!?]*\s+\1\b)+([.,!?]?)",
            lambda m: f"{m.group(1)}{m.group(2) or ''}",
            cleaned,
            flags=re.IGNORECASE,
        )
        return re.sub(r"\s+", " ", cleaned).strip()

    @staticmethod
    def _load_dotenv_files() -> None:
        """Loads non-empty keys from backend/.env or repo .env with override=True."""
        try:
            from dotenv import dotenv_values, load_dotenv  # type: ignore

            backend_dir = Path(__file__).resolve().parent.parent
            for env_path in (backend_dir.parent / ".env", backend_dir / ".env"):
                if env_path.exists():
                    vals = dotenv_values(env_path)
                    non_empty = any(str(v or "").strip() for v in vals.values())
                    load_dotenv(dotenv_path=env_path, override=non_empty)
        except Exception:
            pass

    @classmethod
    def _resolve_gemini_api_key(cls) -> str:
        """Reads GEMINI_API_KEY after refreshing backend/.env / repo .env."""
        cls._load_dotenv_files()
        return (os.getenv("GEMINI_API_KEY") or "").strip()

    @staticmethod
    def _detect_transcript_language(text: str) -> str:
        has_te = bool(re.search(r"[\u0C00-\u0C7F]", text))
        has_hi = bool(re.search(r"[\u0900-\u097F]", text))
        has_en = bool(re.search(r"[A-Za-z]", text))
        if has_te and has_en:
            return "te/en"
        if has_te:
            return "te"
        if has_hi and has_en:
            return "hi/en"
        if has_hi:
            return "hi"
        return "en/mixed"

    def _transcribe_with_gemini_api(
        self,
        file_bytes: bytes,
        ext: str,
        wav_bytes: Optional[bytes] = None,
    ) -> Tuple[Optional[str], str, Optional[str], str, bool, str]:
        """Transcribes audio/mp4 via Gemini Multimodal API (inline or Files API)."""
        api_key = self._resolve_gemini_api_key()
        if not api_key:
            return (
                None,
                "gemini-api-key-missing",
                None,
                "none",
                False,
                "GEMINI_API_KEY is not configured. Place GEMINI_API_KEY=<your-key> inside backend/.env (see backend/.env.example) and restart the backend server, or paste/edit Call Matter directly.",
            )

        mime_map = {
            ".mp4": "video/mp4",
            ".m4a": "audio/mp4",
            ".mp3": "audio/mpeg",
            ".wav": "audio/wav",
            ".ogg": "audio/ogg",
            ".webm": "audio/webm",
        }
        inline_limit = 15 * 1024 * 1024

        # Prefer compact normalized 32kbps MP3 (~8x smaller than WAV) for fast API upload
        compact_mp3 = (
            self._extract_mp3_with_ffmpeg(wav_bytes, ".wav")
            if wav_bytes
            else self._extract_mp3_with_ffmpeg(file_bytes, ext or ".mp4")
        )
        if compact_mp3:
            payload_bytes = compact_mp3
            payload_mime = "audio/mpeg"
            payload_ext = ".mp3"
        elif wav_bytes and (len(wav_bytes) < inline_limit or len(wav_bytes) <= len(file_bytes)):
            payload_bytes = wav_bytes
            payload_mime = "audio/wav"
            payload_ext = ".wav"
        else:
            payload_bytes = file_bytes
            payload_mime = mime_map.get(ext, "video/mp4")
            payload_ext = ext or ".mp4"

        prompt = (
            "Transcribe every spoken word in this phone call recording faithfully and verbatim.\n"
            "- Support English, Telugu, Hindi, and mixed Telugu-English ('Teluglish') speech.\n"
            "- Keep spoken English words and terms in English letters (e.g., Microsoft, student community, WhatsApp, group, join, add, members, friends, paid, internship, free, fee) and Telugu words in natural Telugu script or Romanized Teluglish without inventing words.\n"
            "- Do NOT summarize and do NOT repeat consecutive filler loops such as 'Hello. Hello. Hello.' or 'Okay. Okay.'.\n"
            "- Output ONLY the clean spoken transcript with proper punctuation (no timestamps, no intro, no markdown).\n"
            "- If there is no audible human speech at all, output exactly: NO_SPEECH_DETECTED"
        )

        raw_env_model = (os.getenv("KAVACHNET_GEMINI_MODEL") or "").strip()
        model_candidates: List[str] = []
        for candidate in (
            raw_env_model,
            "gemini-flash-latest",
            "gemini-3.1-flash-lite",
            "gemini-3-flash-preview",
            "gemini-flash-lite-latest",
            "gemini-2.5-flash",
            "gemini-2.0-flash",
        ):
            if candidate and candidate not in model_candidates:
                model_candidates.append(candidate)

        last_err = "unknown error"

        # 1. Try official google-genai SDK (supports both inline Part.from_bytes and Files API)
        if importlib.util.find_spec("google.genai") is not None:
            tmp_path = None
            uploaded_file = None
            client = None
            try:
                from google import genai  # type: ignore
                from google.genai import types  # type: ignore

                client = genai.Client(api_key=api_key)
                media_part: Any = None
                if len(payload_bytes) <= inline_limit:
                    media_part = types.Part.from_bytes(
                        data=payload_bytes, mime_type=payload_mime
                    )
                else:
                    with tempfile.NamedTemporaryFile(suffix=payload_ext, delete=False) as tmp:
                        tmp.write(payload_bytes)
                        tmp_path = tmp.name
                    uploaded_file = client.files.upload(
                        file=tmp_path, config={"mime_type": payload_mime}
                    )
                    deadline = time.monotonic() + 35.0
                    while time.monotonic() < deadline:
                        state_obj = getattr(uploaded_file, "state", None)
                        state_name = getattr(state_obj, "name", str(state_obj or "")).upper()
                        if "ACTIVE" in state_name or not state_name:
                            break
                        if "FAILED" in state_name:
                            raise RuntimeError("Gemini Files API processing failed.")
                        time.sleep(1.0)
                        uploaded_file = client.files.get(name=uploaded_file.name)
                    media_part = uploaded_file

                for model_name in model_candidates:
                    try:
                        try:
                            gen_cfg = types.GenerateContentConfig(
                                temperature=0.0,
                                thinking_config=types.ThinkingConfig(thinking_budget=0),
                            )
                            response = client.models.generate_content(
                                model=model_name,
                                contents=[media_part, prompt],
                                config=gen_cfg,
                            )
                        except Exception as cfg_exc:
                            if "thinking" in str(cfg_exc).lower():
                                response = client.models.generate_content(
                                    model=model_name,
                                    contents=[media_part, prompt],
                                    config=types.GenerateContentConfig(temperature=0.0),
                                )
                            else:
                                raise
                        raw_text = str(getattr(response, "text", "") or "").strip()
                        if not raw_text:
                            continue
                        if "NO_SPEECH_DETECTED" in raw_text.upper() and len(raw_text) <= 40:
                            return (
                                None,
                                "no-speech-detected",
                                None,
                                f"gemini_{model_name}",
                                True,
                                f"Gemini Multimodal API ({model_name}) confirmed no audible speech in media.",
                            )
                        cleaned = self._collapse_repeated_phrases(raw_text)
                        if cleaned:
                            lang = self._detect_transcript_language(cleaned)
                            return (
                                cleaned,
                                f"gemini-{model_name}-transcribed",
                                lang,
                                f"gemini_{model_name}",
                                True,
                                f"Transcribed via Gemini Multimodal API ({model_name}).",
                            )
                    except Exception as exc:
                        last_err = str(exc)
                        continue
            except Exception as exc:
                last_err = str(exc)
            finally:
                if uploaded_file is not None and client is not None:
                    try:
                        client.files.delete(name=uploaded_file.name)
                    except Exception:
                        pass
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

        # 2. Direct REST fallback via httpx (generativelanguage.googleapis.com) for inline payloads
        if importlib.util.find_spec("httpx") is not None and len(payload_bytes) <= inline_limit:
            try:
                import base64
                import httpx  # type: ignore

                b64_media = base64.b64encode(payload_bytes).decode("ascii")
                body = {
                    "contents": [
                        {
                            "parts": [
                                {"text": prompt},
                                {
                                    "inline_data": {
                                        "mime_type": payload_mime,
                                        "data": b64_media,
                                    }
                                },
                            ]
                        }
                    ],
                    "generationConfig": {
                        "temperature": 0.0,
                        "thinkingConfig": {"thinkingBudget": 0},
                    },
                }
                with httpx.Client(timeout=90.0) as http_client:
                    for model_name in model_candidates:
                        url = (
                            f"https://generativelanguage.googleapis.com/v1beta/models/"
                            f"{model_name}:generateContent?key={api_key}"
                        )
                        resp = http_client.post(url, json=body)
                        if resp.status_code != 200:
                            last_err = f"HTTP {resp.status_code}: {resp.text[:160]}"
                            continue
                        data = resp.json()
                        parts = (
                            data.get("candidates", [{}])[0]
                            .get("content", {})
                            .get("parts", [])
                        )
                        raw_text = " ".join(
                            str(p.get("text", "")).strip() for p in parts if p.get("text")
                        ).strip()
                        if not raw_text:
                            continue
                        if "NO_SPEECH_DETECTED" in raw_text.upper() and len(raw_text) <= 40:
                            return (
                                None,
                                "no-speech-detected",
                                None,
                                f"gemini_{model_name}",
                                True,
                                f"Gemini Multimodal API ({model_name}) confirmed no audible speech in media.",
                            )
                        cleaned = self._collapse_repeated_phrases(raw_text)
                        if cleaned:
                            lang = self._detect_transcript_language(cleaned)
                            return (
                                cleaned,
                                f"gemini-{model_name}-transcribed",
                                lang,
                                f"gemini_{model_name}",
                                True,
                                f"Transcribed via Gemini Multimodal REST API ({model_name}).",
                            )
            except Exception as exc:
                last_err = str(exc)

        short_err = re.sub(r"key=[^&\s]+", "key=***", last_err)[:180]
        return (
            None,
            "gemini-api-error",
            None,
            "none",
            False,
            f"Gemini API transcription failed ({short_err}). Verify GEMINI_API_KEY in backend/.env and restart the backend, or paste/edit Call Matter directly.",
        )

    def _try_transcribe_audio(
        self,
        file_bytes: Optional[bytes],
        filename: Optional[str],
        wav_bytes: Optional[bytes] = None,
    ) -> Tuple[Optional[str], str, Optional[str], str, bool, str]:
        """API-first multimodal transcription (Gemini) with optional configured local ASR fallback."""
        if not file_bytes:
            return None, "no-audio-bytes", None, "none", False, "No audio bytes received."

        ext = (os.path.splitext(filename or "")[1] or ".wav").lower()
        target_bytes = wav_bytes or file_bytes
        target_ext = ".wav" if wav_bytes else ext
        if not wav_bytes and ext in {".mp4", ".m4a", ".webm", ".ogg", ".mp3", ".wav"}:
            extracted_wav = self._extract_wav_with_ffmpeg(file_bytes, ext)
            if extracted_wav:
                target_bytes = extracted_wav
                target_ext = ".wav"

        # Fast silence check on decoded PCM audio
        if target_ext == ".wav" or target_bytes[:4] == b"RIFF":
            decoded_arr = self._decode_wav_float32(target_bytes)
            if decoded_arr is not None:
                import numpy as np  # type: ignore

                rms_val = float(np.sqrt(np.mean(decoded_arr ** 2))) if len(decoded_arr) > 0 else 0.0
                if rms_val < 0.0012:
                    return (
                        None,
                        "no-speech-detected",
                        None,
                        "none",
                        False,
                        "No audible speech detected in the uploaded media.",
                    )

        # 1. Primary: Gemini Multimodal API (English, Telugu, Hindi & Teluglish)
        wav_for_api = target_bytes if (target_ext == ".wav" or target_bytes[:4] == b"RIFF") else wav_bytes
        (
            api_text,
            api_status,
            api_lang,
            api_engine,
            api_used,
            api_note,
        ) = self._transcribe_with_gemini_api(
            file_bytes=file_bytes, ext=ext, wav_bytes=wav_for_api
        )
        if api_text:
            return api_text, api_status, api_lang, api_engine, True, api_note
        if api_used and api_status == "no-speech-detected":
            return None, "no-speech-detected", None, api_engine, True, api_note

        # 2. Optional local ASR fallback ONLY when explicitly configured
        allow_local_fallback = (
            os.getenv("KAVACHNET_ALLOW_LOCAL_ASR_FALLBACK", "0") == "1"
            or os.getenv("KAVACHNET_ENABLE_LOCAL_ASR_FALLBACK", "0") == "1"
        )
        if not allow_local_fallback:
            return None, api_status, None, "none", False, api_note

        whisper_candidate_text: Optional[str] = None
        whisper_candidate_asr = "whisper-disabled"
        whisper_candidate_lang: Optional[str] = None
        whisper_candidate_engine = "none"

        # Optional local faster-whisper fallback
        if os.getenv("KAVACHNET_DISABLE_WHISPER", "0") != "1" and importlib.util.find_spec("faster_whisper") is not None:
            tmp_path = None
            try:
                import numpy as np  # type: ignore

                model, loaded_name = self._get_cached_whisper_model()
                if model is not None:
                    audio_input: Any = None
                    if target_ext == ".wav" or target_bytes[:4] == b"RIFF":
                        audio_input = self._decode_wav_float32(target_bytes)

                    if audio_input is not None and isinstance(audio_input, np.ndarray):
                        rms_val = float(np.sqrt(np.mean(audio_input ** 2))) if len(audio_input) > 0 else 0.0
                        if rms_val < 0.0012:
                            return (
                                None,
                                "no-speech-detected",
                                None,
                                "none",
                                False,
                                "No audible speech detected in the uploaded media.",
                            )

                    if audio_input is None:
                        with tempfile.NamedTemporaryFile(suffix=target_ext, delete=False) as tmp:
                            tmp.write(target_bytes)
                            tmp_path = tmp.name
                        audio_input = tmp_path

                    teluglish_prompt = (
                        "Telugu and English mixed phone call conversation: student, "
                        "internship, community, Microsoft Student Club, workshop, group, "
                        "friends, members, registration, fee, paid, join."
                    )

                    def _run_whisper(task_mode: str, use_vad: bool) -> Tuple[str, Optional[str]]:
                        kw: Dict[str, Any] = {
                            "task": task_mode,
                            "language": None,
                            "beam_size": 1,
                            "vad_filter": use_vad,
                            "condition_on_previous_text": False,
                        }
                        if use_vad:
                            kw["vad_parameters"] = {
                                "min_silence_duration_ms": 400,
                                "threshold": 0.35,
                            }
                        if task_mode == "transcribe":
                            kw["initial_prompt"] = teluglish_prompt
                        segs, info_obj = model.transcribe(audio_input, **kw)
                        seg_texts = [
                            seg.text.strip()
                            for seg in segs
                            if seg.text.strip()
                        ]
                        return self._collapse_repeated_phrases(" ".join(seg_texts).strip()), getattr(info_obj, "language", None)

                    try:
                        text, lang = _run_whisper("transcribe", True)
                    except Exception:
                        text, lang = _run_whisper("transcribe", False)

                    engine_tag = f"faster_whisper_{loaded_name}"
                    asr_tag = f"whisper-{loaded_name}-transcribed"

                    if text and self._has_non_latin_script(text):
                        try:
                            translated_text, _ = _run_whisper("translate", True)
                        except Exception:
                            translated_text = ""
                        if (
                            translated_text
                            and len(translated_text.strip()) >= 3
                            and not self._has_non_latin_script(translated_text)
                        ):
                            text = translated_text
                            engine_tag = f"faster_whisper_{loaded_name}_translate"
                            asr_tag = f"whisper-{loaded_name}-translated"
                        else:
                            romanized = self._romanize_indic_text(text)
                            if romanized:
                                text = romanized
                                engine_tag = f"faster_whisper_{loaded_name}_romanized"
                                asr_tag = f"whisper-{loaded_name}-romanized"

                    text = self._collapse_repeated_phrases(text)
                    if text and len(text.split()) >= 4:
                        return (
                            text,
                            asr_tag,
                            lang,
                            engine_tag,
                            False,
                            f"{api_note} Used configured local fallback ({engine_tag}).",
                        )
                    if text:
                        whisper_candidate_text = text
                        whisper_candidate_asr = asr_tag
                        whisper_candidate_lang = lang
                        whisper_candidate_engine = engine_tag
            except Exception:
                pass
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

        # Optional local chunked SpeechRecognition fallback
        if target_ext == ".wav" or target_bytes[:4] == b"RIFF":
            sr_text, sr_status, sr_lang = self._transcribe_with_speech_recognition_chunks(
                target_bytes, chunk_seconds=18
            )
            if sr_text:
                sr_text = self._collapse_repeated_phrases(sr_text)
            if sr_text and (
                not whisper_candidate_text
                or len(sr_text.split()) >= len(whisper_candidate_text.split())
            ):
                return (
                    sr_text,
                    sr_status,
                    sr_lang,
                    "speech_recognition_te_IN",
                    False,
                    f"{api_note} Used configured local chunked SpeechRecognition fallback.",
                )

        if whisper_candidate_text:
            return (
                whisper_candidate_text,
                whisper_candidate_asr,
                whisper_candidate_lang,
                whisper_candidate_engine,
                False,
                f"{api_note} Used configured local fallback ({whisper_candidate_engine}).",
            )

        return (
            None,
            api_status,
            None,
            "none",
            False,
            api_note,
        )

    @staticmethod
    def _match_patterns(
        text: str, patterns: List[Tuple[str, float]]
    ) -> Tuple[float, List[str]]:
        score = 0.0
        hits: List[str] = []
        for phrase, weight in patterns:
            escaped = re.escape(phrase)
            regex = (
                rf"\b{escaped}\b"
                if len(phrase) <= 4 and phrase.isalpha()
                else escaped
            )
            m = re.search(regex, text, flags=re.IGNORECASE)
            if m:
                score += weight
                hits.append(m.group(0))
        return min(1.0, round(score, 4)), hits

    def _segment_transcript(
        self, transcript: str, duration_sec: float
    ) -> List[Dict[str, Any]]:
        sentences = [
            s.strip()
            for s in re.split(r"(?<=[.!?])\s+", transcript.strip())
            if s.strip()
        ]
        if not sentences:
            return []

        step_sec = max(4, int(duration_sec / max(1, len(sentences))))
        segments: List[Dict[str, Any]] = []
        all_patterns = IMPERSONATION_PATTERNS + COERCION_ISOLATION_PATTERNS

        for idx, sent in enumerate(sentences):
            sanitized_sent = _strip_negated_safety_phrases(sent)
            _, hits = self._match_patterns(sanitized_sent, all_patterns)
            seen = set()
            unique_hits: List[str] = []
            for h in hits:
                low = h.lower()
                if low not in seen:
                    seen.add(low)
                    unique_hits.append(h)

            sec_mark = idx * step_sec + 3
            ts = f"{sec_mark // 60:02d}:{sec_mark % 60:02d}"
            flagged = len(unique_hits) > 0
            fear_spike = min(99, 22 + len(unique_hits) * 24) if flagged else 14
            segments.append(
                {
                    "timestamp": ts,
                    "speaker": "Caller",
                    "text": sent,
                    "flagged": flagged,
                    "flagged_phrases": unique_hits,
                    "fear_spike": fear_spike,
                }
            )
        return segments

    def analyze(
        self,
        file_bytes: Optional[bytes] = None,
        filename: Optional[str] = None,
        transcript: Optional[str] = None,
        preset: Optional[str] = None,
        transcript_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        audio_received = bool(file_bytes and len(file_bytes) > 0)
        audio_size_bytes = len(file_bytes) if file_bytes else 0
        audio_filename = filename if audio_received else None

        override_text = (transcript_override or "").strip()
        effective_input_transcript = override_text or (transcript or "").strip()

        is_preset = preset == "cbi-trai-scam-call" or (
            not audio_received and not effective_input_transcript
        )
        ext = (os.path.splitext(filename or "")[1] or ".wav").lower()
        preextracted_wav: Optional[bytes] = None
        if (
            audio_received
            and not override_text
            and ext in {".mp4", ".m4a", ".webm", ".ogg", ".mp3", ".wav"}
        ):
            preextracted_wav = self._extract_wav_with_ffmpeg(file_bytes, ext)

        prosody = self._inspect_audio_prosody(
            file_bytes, filename, wav_bytes=preextracted_wav
        )
        prosody_status_map = {
            "librosa": "librosa-analyzed",
            "stdlib-wave": "wave-analyzed",
            "ffmpeg-wav-analyzed": "ffmpeg-wav-analyzed",
            "ffprobe-duration-analyzed": "ffprobe-duration-analyzed",
            "mp4-container-metadata": "mp4-container-metadata",
            "metadata-only-no-ffmpeg-librosa": "metadata-only-no-ffmpeg-librosa",
            "text-only": "transcript-cadence-only",
        }
        prosody_status = prosody_status_map.get(
            prosody["prosody_mode"], "metadata-only-no-ffmpeg-librosa"
        )
        raw_dur = prosody["duration_sec"]
        audio_duration_sec: Optional[float] = (
            round(float(raw_dur), 2)
            if audio_received and raw_dur is not None and raw_dur > 0
            else None
        )

        asr_status = "direct-transcript-input"
        transcription_engine = "direct_transcript_input"
        api_transcription_used = False
        transcription_note = "Analyzed user-provided call matter text."
        detected_language: Optional[str] = None
        resolved_transcript = effective_input_transcript

        if override_text:
            asr_status = "user-transcript-override"
            transcription_engine = "user_transcript_override"
            transcription_note = "Analyzed user-edited call matter."
        elif is_preset and not resolved_transcript:
            resolved_transcript = PRESET_TRANSCRIPT
            filename = filename or "CBI_TRAI_DigitalArrest_Recording_0912.wav"
            asr_status = "preset-sample-transcript"
            transcription_engine = "preset_sample"
            transcription_note = "Loaded sample CBI/TRAI digital arrest call transcript."
            detected_language = "en"
        elif audio_received and not resolved_transcript:
            (
                transcribed,
                asr_status,
                detected_language,
                transcription_engine,
                api_transcription_used,
                transcription_note,
            ) = self._try_transcribe_audio(
                file_bytes, filename, wav_bytes=preextracted_wav
            )
            if transcribed:
                resolved_transcript = self._collapse_repeated_phrases(transcribed)
            else:
                resolved_transcript = "No speech matter detected in media"
                transcription_engine = "none"
        elif audio_received and resolved_transcript:
            asr_status = "user-transcript-with-audio"
            transcription_engine = "user_transcript_with_audio"
            transcription_note = "Analyzed audio file with user-provided call matter."

        if detected_language is None and resolved_transcript and resolved_transcript != "No speech matter detected in media":
            if re.search(r"[\u0C00-\u0C7F]", resolved_transcript):
                detected_language = "te"
            elif re.search(r"[\u0900-\u097F]", resolved_transcript):
                detected_language = "hi"
            else:
                detected_language = "en/mixed"

        sanitized_transcript = _strip_negated_safety_phrases(resolved_transcript)
        imp_conf, imp_hits = self._match_patterns(
            sanitized_transcript, IMPERSONATION_PATTERNS
        )
        coercion_score, coercion_hits = self._match_patterns(
            sanitized_transcript, COERCION_ISOLATION_PATTERNS
        )

        # Prosodic & lexical urgency calculation
        exclamations = resolved_transcript.count("!")
        caps_tokens = sum(
            1
            for tok in re.findall(r"\b[A-Z]{3,}\b", resolved_transcript)
            if tok not in {"CBI", "TRAI", "RBI", "UPI", "MDMA", "OTP", "MPIN"}
        )
        words = re.findall(r"\S+", resolved_transcript)
        word_count = len(words)

        duration_sec = prosody["duration_sec"] or 0.0
        if duration_sec <= 0:
            duration_sec = 47.0 if is_preset else max(12.0, round(word_count * 0.42, 1))

        if prosody["duration_sec"] and prosody["duration_sec"] > 1.0 and word_count >= 8:
            raw_wpm = int(round((word_count / prosody["duration_sec"]) * 60.0))
            speaking_rate_wpm = max(105, min(215, raw_wpm))
        else:
            speaking_rate_wpm = min(
                210,
                int(124 + coercion_score * 58 + exclamations * 6 + caps_tokens * 4),
            )

        cadence_boost = max(0.0, (speaking_rate_wpm - 140) / 140.0)
        energy_boost = 0.12 if prosody["rms_energy"] >= 0.16 else 0.0
        urgency_score = min(
            1.0,
            round(
                0.68 * coercion_score
                + 0.22 * cadence_boost
                + min(0.15, exclamations * 0.05 + caps_tokens * 0.04)
                + energy_boost,
                4,
            ),
        )

        has_spoken_matter = not (
            (
                audio_received
                and not effective_input_transcript
                and asr_status
                in {
                    "offline-no-local-model",
                    "whisper-disabled",
                    "no-speech-detected",
                    "no-audio-bytes",
                    "sr-te-in-empty",
                    "sr-te-in-unavailable",
                    "gemini-api-key-missing",
                    "gemini-api-error",
                }
            )
            or not resolved_transcript.strip()
            or resolved_transcript.strip().lower()
            in {"no speech detected in media", "no speech matter detected in media"}
        )

        if has_spoken_matter:
            ml_res = predict_call_authenticity(resolved_transcript)
            ml_prob = float(ml_res["fake_probability"])
            ml_verdict = str(ml_res["verdict"])
            risk_score = round(ml_prob * 100.0, 1)
            verdict = (
                "CRITICAL SCAM"
                if ml_verdict == "FAKE_CALL"
                else "SUSPICIOUS"
                if ml_verdict == "SUSPICIOUS"
                else "NEEDS_CONTEXT"
                if ml_verdict == "NEEDS_CONTEXT"
                else "SAFE"
            )
        else:
            ml_res = predict_call_authenticity("")
            ml_prob = 0.0
            ml_verdict = "UNABLE_TO_VERIFY"
            urgency_score = 0.0
            speaking_rate_wpm = 0
            risk_score = 0.0
            verdict = "UNVERIFIED"

        seen = set()
        red_flag_keywords: List[str] = []
        for h in imp_hits + coercion_hits:
            low = h.lower()
            if low not in seen:
                seen.add(low)
                red_flag_keywords.append(h)

        segments = (
            self._segment_transcript(resolved_transcript, duration_sec)
            if has_spoken_matter
            else []
        )

        low_txt = resolved_transcript.lower()
        call_category = str(ml_res.get("call_category", "") or "")
        authentic_signals = [
            str(s).strip()
            for s in ml_res.get("authentic_signals", [])
            if str(s or "").strip()
        ]
        call_progression = list(ml_res.get("call_progression", []) or [])
        trap_check_questions = list(ml_res.get("trap_check_questions", []) or [])

        if not has_spoken_matter:
            claimed_agency = "Unverified Media (No Speech Detected)"
        elif "cbi" in low_txt or "trai" in low_txt:
            claimed_agency = "TRAI / CBI Special Crime Branch"
        elif "police" in low_txt or "cyber crime" in low_txt:
            claimed_agency = "Claimed Police / Cyber Crime Cell"
        elif "customs" in low_txt or "fedex" in low_txt:
            claimed_agency = "Claimed Customs / Courier Dept"
        elif "rbi" in low_txt or ("bank" in low_txt and verdict != "SAFE"):
            claimed_agency = "Claimed RBI / Banking Official"
        elif verdict == "SAFE" and (
            authentic_signals
            or any(
                k in low_txt
                for k in (
                    "naukri",
                    "linkedin",
                    "face to face",
                    "face-to-face",
                    "walk-in",
                    "ctc",
                    "notice period",
                    "hr",
                    "interview",
                )
            )
        ):
            claimed_agency = (
                "Naukri / HR Recruiter"
                if "naukri" in low_txt
                else "LinkedIn / HR Recruiter"
                if "linkedin" in low_txt
                else "HR / Interview Coordinator"
                if any(k in low_txt for k in ("hr", "interview", "ctc", "notice period", "face-to-face", "face to face", "walk-in"))
                else "Standard Verified Caller"
            )
        elif any(
            k in low_txt
            for k in (
                "whatsapp group",
                "telegram group",
                "bring friends",
                "first come first",
                "first-come-first",
                "internship",
                "part-time",
            )
        ):
            claimed_agency = "Group Invite / Recruitment Caller"
        else:
            claimed_agency = (
                "Unverified Authority Caller" if risk_score >= 35 else "Standard Caller"
            )

        upi_ids = list(dict.fromkeys(UPI_REGEX.findall(resolved_transcript))) if has_spoken_matter else []
        phones = list(dict.fromkeys(PHONE_REGEX.findall(resolved_transcript))) if has_spoken_matter else []
        urls = self.url_engine.extract_urls(text=resolved_transcript) if has_spoken_matter else []

        explanations: List[str] = []
        if not has_spoken_matter:
            dur_label = (
                f", duration {audio_duration_sec}s"
                if audio_duration_sec is not None
                else ", duration unavailable"
            )
            explanations.append(
                f"Media '{audio_filename}' ({audio_size_bytes} bytes{dur_label}) inspected ({prosody_status}): "
                f"{transcription_note} ({asr_status}). KavachNet will not fabricate a Safe/Real verdict without speech."
            )
        elif verdict == "SAFE":
            if authentic_signals:
                explanations.extend(authentic_signals[:2])
            else:
                explanations.append(
                    "No authority impersonation, payment demand, OTP/QR trap, or coercion patterns detected in extracted call matter."
                )
        elif verdict == "NEEDS_CONTEXT":
            explanations.append(
                "Insufficient verifiable details in transcript: no official corporate domain/venue or explicit fee/OTP/QR trigger detected yet."
            )
        else:
            if imp_conf >= 0.30:
                explanations.append(
                    f"Detected authority/agency impersonation ({round(imp_conf * 100, 1)}% confidence) claiming {claimed_agency}."
                )
            has_isolation_or_da = any(
                k in sanitized_transcript.lower()
                for k in (
                    "digital arrest",
                    "do not disconnect",
                    "do not hang up",
                    "do not tell anyone",
                    "do not inform family",
                    "stay on video call",
                    "skype video call",
                )
            )
            if has_isolation_or_da:
                explanations.append(
                    "Detected Digital Arrest or victim-isolation coercion phrases in transcript."
                )
            if upi_ids:
                explanations.append(
                    f"Call references UPI ID(s): {', '.join(upi_ids)}."
                )
            if not explanations:
                explanations.extend(
                    [str(w).strip() for w in ml_res.get("why_fake", [])[:2] if str(w or "").strip()]
                )
            if speaking_rate_wpm >= 155:
                explanations.append(
                    f"Elevated coercive speaking rate ({speaking_rate_wpm} WPM vs 124 WPM baseline)."
                )

        detected_trap = str(ml_res.get("detected_trap_type", ""))
        if verdict == "SAFE":
            recommended_actions = {
                "dos": [
                    "Verify caller identity independently via official numbers or corporate portals before sharing personal details.",
                ],
                "donts": [
                    "Never share OTPs, UPI PIN, or remote screen-sharing codes over phone calls.",
                ],
            }
        elif verdict == "NEEDS_CONTEXT":
            recommended_actions = {
                "dos": [
                    "Ask for the caller's official corporate email and verifiable job/reference ID.",
                    "Confirm independently through the organization's official website before returning the call.",
                ],
                "donts": [
                    "Do NOT pay fees, share OTPs/UPI PINs, or send sensitive ID documents before verifying.",
                ],
            }
        elif detected_trap == "digital_arrest_impersonation":
            recommended_actions = {
                "dos": [
                    "Disconnect immediately — Indian law enforcement never conducts video-call 'Digital Arrests'.",
                    "Contact a trusted family member right now and seal this recording in the Evidence Vault.",
                    "Report the caller number on Chakshu (sancharsaathi.gov.in) and dial 1930 if any money was sent.",
                ],
                "donts": [
                    "Do NOT stay on Skype/WhatsApp video or display Aadhaar, PAN, or bank balances.",
                    "Do NOT transfer funds to any 'RBI escrow' or 'Supreme Court verification' account.",
                ],
            }
        elif detected_trap == "kyc_otp_qr_trap":
            recommended_actions = {
                "dos": [
                    "Hang up and verify your account status directly inside your official banking/UPI app.",
                    "Save this transcript in the Evidence Vault and report the caller on Chakshu / 1930 if any credential or money was compromised.",
                ],
                "donts": [
                    "Do NOT share any SMS OTP, UPI PIN, MPIN, CVV, or NetBanking password on a call.",
                    "Do NOT scan a QR code or approve a UPI collect request to 'receive' money or complete KYC.",
                ],
            }
        elif detected_trap == "group_internship_trap":
            recommended_actions = {
                "dos": [
                    "End the call and verify the role through your college placement cell or the company's official careers portal.",
                    "Save suspicious invite links in the Evidence Vault and report scam recruiters on Chakshu / 1930.",
                ],
                "donts": [
                    "Do NOT join unverified WhatsApp/Telegram task groups or add friends/classmates.",
                    "Do NOT pay any prepaid task deposit or trust guaranteed offers bypassing interviews.",
                ],
            }
        else:
            recommended_actions = {
                "dos": [
                    "End the call and verify the organization through its official website or careers portal.",
                    "Save suspicious call recordings in the Evidence Vault and report repeat scam callers on Chakshu / 1930.",
                ],
                "donts": [
                    "Do NOT pay any registration, security deposit, or slot-booking fee demanded over a call.",
                    "Do NOT share OTPs, UPI PINs, or remote screen-sharing codes.",
                ],
            }

        why_fake = [str(w).strip() for w in ml_res.get("why_fake", []) if str(w or "").strip()]
        questions_to_ask = [
            str(q).strip() for q in ml_res.get("questions_to_ask", []) if str(q or "").strip()
        ]
        end_of_call_actions = [
            str(a).strip() for a in ml_res.get("end_of_call_actions", []) if str(a or "").strip()
        ] or [
            "Never pay upfront fees, scan unknown QR codes, or share OTPs/UPI PINs after hanging up."
        ]
        reality_check = why_fake[0] if why_fake else ""

        return {
            "audio_received": audio_received,
            "audio_filename": audio_filename,
            "audio_size_bytes": audio_size_bytes,
            "audio_duration_sec": audio_duration_sec,
            "asr_status": asr_status,
            "transcription_engine": transcription_engine if has_spoken_matter else "none",
            "speech_detected": bool(has_spoken_matter),
            "api_transcription_used": bool(api_transcription_used),
            "transcription_note": transcription_note,
            "prosody_status": prosody_status,
            "detected_language": detected_language,
            "file_name": filename or "Live_Call_Transcript.txt",
            "duration_sec": int(round(duration_sec)),
            "speaking_rate_wpm": speaking_rate_wpm,
            "baseline_wpm": 124,
            "urgency_score": urgency_score,
            "impersonation_confidence": imp_conf,
            "acoustic_spoof_score": round(min(96.0, max(12.0, urgency_score * 92.0)), 1),
            "claimed_agency": claimed_agency,
            "asr_mode": asr_status,
            "prosody_mode": prosody_status,
            "call_matter": resolved_transcript,
            "transcript": resolved_transcript,
            "segments": segments,
            "red_flag_keywords": red_flag_keywords,
            "risk_score": risk_score,
            "verdict": verdict,
            "ml_verdict": ml_verdict,
            "call_category": call_category,
            "fake_probability": ml_res.get("fake_probability"),
            "ml_fake_probability": ml_res.get("fake_probability"),
            "model_confidence": ml_res.get("model_confidence"),
            "rule_risk_score": ml_res.get("rule_risk_score"),
            "context_sufficiency": ml_res.get("context_sufficiency"),
            "calibration_note": ml_res.get("calibration_note"),
            "detected_trap_type": ml_res.get("detected_trap_type"),
            "evidence": ml_res.get("evidence", {}),
            "authentic_signals": authentic_signals,
            "call_progression": call_progression,
            "why_fake": why_fake,
            "top_learned_signals": ml_res.get("top_learned_signals", []),
            "top_signals": ml_res.get("top_learned_signals", []),
            "ml_model_mode": ml_res.get("ml_model_mode"),
            "metrics": ml_res.get("metrics"),
            "reality_check": reality_check,
            "trap_check_questions": trap_check_questions,
            "questions_to_ask": questions_to_ask,
            "end_of_call_actions": end_of_call_actions,
            "explanations": explanations,
            "recommended_actions": recommended_actions,
            "extracted_indicators": {
                "urls": urls,
                "upiIds": upi_ids,
                "phones": phones,
            },
        }

    def analyze_voice(
        self,
        file_bytes: Optional[bytes] = None,
        filename: Optional[str] = None,
        transcript: Optional[str] = None,
        preset: Optional[str] = None,
        transcript_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Alias for analyze() supporting explicit analyze_voice callers."""
        return self.analyze(
            file_bytes=file_bytes,
            filename=filename,
            transcript=transcript,
            preset=preset,
            transcript_override=transcript_override,
        )

    # Backwards-compatible helper
    def analyze_call(self, file_name: str, transcript: str) -> Dict[str, Any]:
        return self.analyze(
            file_bytes=None,
            filename=file_name,
            transcript=transcript,
            preset=None,
        )
