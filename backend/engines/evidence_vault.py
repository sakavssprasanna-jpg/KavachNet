"""Tamper-Proof SHA-256 Evidence Vault & NCRP 1930 Dossier Generator."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict


class EvidenceVaultManager:
    """Computes canonical SHA-256 digests for cybercrime incident bundles."""

    @staticmethod
    def compute_sha256(payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def seal_incident(self, incident_payload: Dict[str, Any]) -> Dict[str, Any]:
        timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        digest = self.compute_sha256({**incident_payload, "sealed_at": timestamp_utc})
        return {
            **incident_payload,
            "sealed_at_utc": timestamp_utc,
            "sha256Hash": digest,
        }
