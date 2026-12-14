"""URL Lexical, Hostname Shannon Entropy & WHOIS Domain Age Engine."""

from __future__ import annotations

import ipaddress
import math
import os
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".tk", ".gq", ".zip", ".club")
RESERVED_DOCUMENTATION_DOMAINS = frozenset(
    {"example.com", "example.org", "example.net", "localhost", "invalid", "test"}
)
AUTH_PATH_KEYWORDS = ("login", "signin", "sign-in", "verify", "account", "auth", "password", "reset")
_WHOIS_CACHE: Dict[str, Optional[int]] = {}
BRAND_TOKENS = (
    "sbi",
    "onlinesbi",
    "hdfc",
    "icici",
    "axis",
    "trai",
    "indiapost",
    "epfo",
    "uidai",
    "npci",
    "incometax",
    "google",
    "microsoft",
    "amazon",
    "paypal",
    "paytm",
    "phonepe",
    "gpay",
    "iitb",
    "iitm",
    "iitd",
    "nitw",
    "jntuh",
    "nptel",
    "aicte",
    "swayam",
)

# Exact registrable domains allowed as verified official Indian/platform domains
ALLOWLISTED_DOMAINS = frozenset(
    {
        "onlinesbi.com",
        "onlinesbi.sbi",
        "sbi.co.in",
        "hdfcbank.com",
        "icicibank.com",
        "axisbank.com",
        "npci.org.in",
        "cybercrime.gov.in",
        "sancharsaathi.gov.in",
        "uidai.gov.in",
        "indiapost.gov.in",
        "trai.gov.in",
        "incometax.gov.in",
        "epfindia.gov.in",
        "rbi.org.in",
        "github.com",
        "google.com",
        "amazon.jobs",
        "amazon.com",
        "amazon.in",
        "aws.amazon.com",
        "microsoft.com",
        "servicenow.com",
        "walmart.com",
        "ibm.com",
        "zscaler.com",
        "tcs.com",
        "infosys.com",
        "cisco.com",
        "accenture.com",
        "python.org",
        "fastapi.tiangolo.com",
        "wikipedia.org",
        "iitb.ac.in",
        "iitm.ac.in",
        "iitd.ac.in",
        "nitw.ac.in",
        "jntuh.ac.in",
        "osmania.ac.in",
        "nptel.ac.in",
        "swayam.gov.in",
        "aicte-india.org",
        "ugc.gov.in",
        "nta.ac.in",
        "kluniversity.in",
    }
)

URL_EXTRACT_REGEX = re.compile(
    r"(?:https?://[^\s<>'\"]+|(?:[a-zA-Z0-9-]+\.)+(?:com|in|org|net|jobs|top|xyz|click|tk|gq|zip|club|co|gov|sbi|gle|dev|io|example)(?:/[^\s<>'\"]*)?)",
    re.IGNORECASE,
)


def _split_domain_parts(hostname: str) -> Dict[str, str]:
    """Extracts subdomain, domain, suffix, and exact registrable domain."""
    try:
        import tldextract  # type: ignore

        extractor = tldextract.TLDExtract(suffix_list_urls=None)
        ext = extractor(hostname)
        registered = (
            getattr(ext, "top_domain_under_public_suffix", "")
            or (f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain)
        ).lower()
        return {
            "subdomain": ext.subdomain.lower(),
            "domain": ext.domain.lower(),
            "suffix": f".{ext.suffix.lower()}" if ext.suffix else "",
            "registered_domain": registered,
        }
    except Exception:
        parts = [p for p in hostname.lower().split(".") if p]
        if len(parts) >= 2:
            if (
                len(parts) >= 3
                and parts[-1] == "in"
                and parts[-2] in {"co", "gov", "org", "nic", "ac", "res"}
            ):
                suffix = f".{parts[-2]}.{parts[-1]}"
                domain = parts[-3]
                subdomain = ".".join(parts[:-3])
                registered = f"{domain}{suffix}"
            else:
                suffix = f".{parts[-1]}"
                domain = parts[-2]
                subdomain = ".".join(parts[:-2])
                registered = f"{domain}{suffix}"
        else:
            suffix = ""
            domain = hostname.lower()
            subdomain = ""
            registered = hostname.lower()
        return {
            "subdomain": subdomain,
            "domain": domain,
            "suffix": suffix,
            "registered_domain": registered,
        }


class UrlEntropyEngine:
    """Inspects URLs for allowlisted official domains, DGA entropy, lexical flags, and WHOIS age."""

    def __init__(self, whois_timeout_sec: float = 1.0, enable_whois: bool = True) -> None:
        self.whois_timeout_sec = whois_timeout_sec
        self.enable_whois = enable_whois

    @staticmethod
    def shannon_entropy(value: str) -> float:
        clean = value.strip()
        if not clean:
            return 0.0
        counts = Counter(clean)
        length = len(clean)
        entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
        return round(entropy, 2)

    @staticmethod
    def extract_urls(text: str = "", explicit_url: str = "") -> List[str]:
        candidates: List[str] = []
        if explicit_url.strip():
            candidates.append(explicit_url.strip())
        if text.strip():
            candidates.extend(URL_EXTRACT_REGEX.findall(text))

        deduped: List[str] = []
        seen = set()
        for raw in candidates:
            cleaned = raw.rstrip(".,;:!?)")
            key = cleaned.lower()
            if cleaned and key not in seen:
                seen.add(key)
                deduped.append(cleaned)
        return deduped

    def _safe_whois_age_days(self, domain: str) -> Optional[int]:
        """Safely queries python-whois with cache & strict timeout; returns None if offline."""
        if (
            not self.enable_whois
            or not domain
            or domain in RESERVED_DOCUMENTATION_DOMAINS
            or os.getenv("KAVACHNET_DISABLE_WHOIS", "0") == "1"
        ):
            return None
        if domain in _WHOIS_CACHE:
            return _WHOIS_CACHE[domain]

        def _query() -> Optional[int]:
            try:
                import whois  # type: ignore

                record = whois.whois(domain)
                creation = record.creation_date
                if isinstance(creation, list):
                    creation = creation[0] if creation else None
                if not isinstance(creation, datetime):
                    return None
                if creation.tzinfo is None:
                    creation = creation.replace(tzinfo=timezone.utc)
                delta = datetime.now(timezone.utc) - creation
                return max(0, int(delta.days))
            except Exception:
                return None

        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(_query)
        try:
            age = future.result(timeout=self.whois_timeout_sec)
        except Exception:
            age = None
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        _WHOIS_CACHE[domain] = age
        return age

    @staticmethod
    def _is_ip_host(hostname: str) -> bool:
        host = hostname.strip("[]")
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _inspect_single_url(self, raw_url: str) -> Dict[str, Any]:
        has_explicit_https = raw_url.strip().lower().startswith("https://")
        has_explicit_http = raw_url.strip().lower().startswith("http://")
        normalized = raw_url if "://" in raw_url else f"https://{raw_url}"
        parsed = urlparse(normalized)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc
        hostname = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        path_tokens = [tok for tok in re.split(r"[/._-]+", path.lower()) if tok]
        auth_path_tokens = [tok for tok in path_tokens if tok in AUTH_PATH_KEYWORDS]

        entropy = self.shannon_entropy(hostname)
        parts = _split_domain_parts(hostname)
        registered = parts["registered_domain"]
        has_at_redirect = "@" in netloc or "@" in raw_url
        is_ip = bool(hostname) and self._is_ip_host(hostname)
        is_reserved = (
            registered in RESERVED_DOCUMENTATION_DOMAINS
            or hostname in RESERVED_DOCUMENTATION_DOMAINS
            or parts["suffix"] == ".example"
        )

        # Strict exact-registrable-domain allowlist check (rejects onlinesbi.com.xyz, sbi-kyc.top, @ spoofs)
        is_allowlisted = (
            not has_at_redirect
            and not is_ip
            and registered in ALLOWLISTED_DOMAINS
            and (hostname == registered or hostname.endswith(f".{registered}"))
        )

        if is_allowlisted and (scheme == "https" or has_explicit_https):
            return {
                "url": raw_url,
                "scheme": scheme,
                "hostname": hostname,
                "registered_domain": registered,
                "path": path,
                "auth_path_tokens": auth_path_tokens,
                "is_official": True,
                "is_reserved": False,
                "url_classification": "BENIGN",
                "reputation": "VERIFIED_OFFICIAL",
                "threat_intel_status": "OFFICIAL_ALLOWLIST",
                "hostname_entropy": entropy,
                "domain_age_days": 3650,
                "lexical_flags": ["VERIFIED_OFFICIAL_DOMAIN"],
                "risk_score": 4.0,
            }

        if is_allowlisted and scheme != "https":
            return {
                "url": raw_url,
                "scheme": scheme,
                "hostname": hostname,
                "registered_domain": registered,
                "path": path,
                "auth_path_tokens": auth_path_tokens,
                "is_official": True,
                "is_reserved": False,
                "url_classification": "SUSPICIOUS",
                "reputation": "VERIFIED_OFFICIAL_INSECURE_HTTP",
                "threat_intel_status": "OFFICIAL_ALLOWLIST",
                "hostname_entropy": entropy,
                "domain_age_days": 3650,
                "lexical_flags": ["VERIFIED_OFFICIAL_DOMAIN", "INSECURE_HTTP_SCHEME"],
                "risk_score": 28.0,
            }

        flags: List[str] = []
        score = 0.0

        if is_reserved:
            flags.append("RESERVED_DOCUMENTATION_DOMAIN")

        # 1. @ redirect / credential-userinfo obfuscation
        if has_at_redirect:
            flags.append("AT_SYMBOL_REDIRECT")
            score += 34.0

        # 2. Raw IP address host
        if is_ip:
            flags.append("RAW_IP_URL")
            score += 38.0

        # 3. Suspicious TLD
        if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
            flags.append(f"SUSPICIOUS_TLD ({parts['suffix']})")
            score += 28.0

        # 4. Lookalike brand token on non-allowlisted domain + subdomain domain spoof check
        host_labels = set(re.split(r"[.-]+", hostname))
        matched_brands = [
            b
            for b in BRAND_TOKENS
            if (b in host_labels if len(b) <= 5 else b in hostname)
        ]
        if matched_brands:
            flags.append(
                f"BRAND_IMPERSONATION ({', '.join(b.upper() for b in matched_brands)})"
            )
            score += 38.0

        sub_lower = parts["subdomain"]
        if sub_lower and re.search(
            r"(?:^|\.)(?:com|org|net|in|co|gov|sbi)(?:\.|$)", sub_lower
        ):
            flags.append(f"SUBDOMAIN_DOMAIN_SPOOF ({sub_lower})")
            score += 28.0

        # 5. Excessive subdomains (skip for raw IPv4 hosts)
        sub_labels = [s for s in sub_lower.split(".") if s]
        if not is_ip and (len(sub_labels) >= 2 or hostname.count(".") >= 3):
            flags.append("EXCESSIVE_SUBDOMAINS")
            score += 14.0

        # 6. Hostname Shannon Entropy (DGA / randomized string detection)
        if entropy >= 4.15:
            flags.append(f"HIGH_HOSTNAME_ENTROPY ({entropy})")
            score += 22.0
        elif entropy >= 3.75:
            flags.append(f"MODERATE_HOSTNAME_ENTROPY ({entropy})")
            score += 6.0

        # 7. Transport security & auth path context (never classified malicious from keywords alone)
        if has_explicit_http and auth_path_tokens:
            flags.append(f"UNENCRYPTED_HTTP_AUTH_PATH ({'/'.join(auth_path_tokens)})")
            score += 24.0
        elif has_explicit_http:
            flags.append("INSECURE_HTTP_SCHEME")
            score += 10.0

        # 8. Safe WHOIS domain age lookup (skipped for raw IPs and reserved hosts)
        domain_age_days: Optional[int] = None
        if registered and not is_ip and not is_reserved:
            domain_age_days = self._safe_whois_age_days(registered)
            if domain_age_days is not None and domain_age_days < 30:
                flags.append(f"NEWLY_REGISTERED_DOMAIN ({domain_age_days}d)")
                score += 30.0

        capped_score = round(min(99.0, score), 1)
        has_high_risk_struct = any(
            f.startswith(("AT_SYMBOL_REDIRECT", "RAW_IP_URL", "BRAND_IMPERSONATION", "SUBDOMAIN_DOMAIN_SPOOF", "SUSPICIOUS_TLD", "NEWLY_REGISTERED_DOMAIN"))
            for f in flags
        )
        if capped_score >= 65.0 or (matched_brands and has_high_risk_struct):
            url_class = "MALICIOUS"
            reputation = "CONFIRMED_PHISHING_INDICATORS"
        elif has_high_risk_struct or (has_explicit_http and bool(auth_path_tokens)) or capped_score >= 24.0:
            url_class = "SUSPICIOUS"
            reputation = (
                "RESERVED_DOC_INSECURE_AUTH"
                if is_reserved
                else "UNVERIFIED_WITH_STRUCTURAL_RISKS"
            )
        else:
            url_class = "UNKNOWN"
            reputation = (
                "RESERVED_DOCUMENTATION_DOMAIN"
                if is_reserved
                else "INSUFFICIENT_REPUTATION_DATA"
                if domain_age_days is None
                else "UNVERIFIED_EXTERNAL_DOMAIN"
            )
            if "INSUFFICIENT_REPUTATION_DATA" not in flags and reputation == "INSUFFICIENT_REPUTATION_DATA":
                flags.append("INSUFFICIENT_REPUTATION_DATA")

        return {
            "url": raw_url,
            "scheme": scheme,
            "hostname": hostname,
            "registered_domain": registered,
            "path": path,
            "auth_path_tokens": auth_path_tokens,
            "is_official": False,
            "is_reserved": is_reserved,
            "url_classification": url_class,
            "reputation": reputation,
            "threat_intel_status": (
                "RESERVED_IANA_DOMAIN" if is_reserved else "NO_EXTERNAL_THREAT_INTEL_MATCH"
            ),
            "hostname_entropy": entropy,
            "domain_age_days": domain_age_days,
            "lexical_flags": flags,
            "risk_score": capped_score,
        }

    def analyze(self, text: str = "", url: str = "") -> Dict[str, Any]:
        extracted = self.extract_urls(text=text, explicit_url=url)
        if not extracted:
            return {
                "urls_analyzed": [],
                "max_entropy": 0.0,
                "domain_age_days": None,
                "lexical_flags": [],
                "url_risk_score": 0.0,
            }

        analyses = [self._inspect_single_url(u) for u in extracted]
        max_entropy = max(a["hostname_entropy"] for a in analyses)
        url_risk_score = max(a["risk_score"] for a in analyses)

        ages = [a["domain_age_days"] for a in analyses if a["domain_age_days"] is not None]
        min_age = min(ages) if ages else None

        seen_flags = set()
        combined_flags: List[str] = []
        for item in analyses:
            for fl in item["lexical_flags"]:
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    combined_flags.append(fl)

        return {
            "urls_analyzed": analyses,
            "max_entropy": round(max_entropy, 2),
            "domain_age_days": min_age,
            "lexical_flags": combined_flags,
            "url_risk_score": round(url_risk_score, 1),
        }
