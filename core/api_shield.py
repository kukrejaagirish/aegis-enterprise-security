"""
AEGIS Core: Fintech API Security & Webhook Tamper Guard
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
Compliance: RBI Master Direction on Digital Payment Security Controls, OWASP API Security Top 10 (2023)
"""

import base64
import hashlib
import hmac
import json
import time
from typing import Dict, List, Optional

WEAK_JWT_SECRETS = [
    "secret", "password", "123456", "changeme", "jwt", "supersecret",
    "your-256-bit-secret", "fatakpay", "test", "dev", "admin", "key",
]


class FintechAPIShield:
    """Verifies webhook integrity and audits JWT issuance for payment APIs."""

    def __init__(self, max_timestamp_drift_sec: int = 300):
        self.max_drift = max_timestamp_drift_sec
        self.seen_nonces = set()

    # ---------- Webhook integrity ----------
    def _expected(self, payload: bytes, secret: str) -> str:
        return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()

    def audit_webhook_request(
        self,
        payload_bytes: bytes,
        signature_header: str,
        secret_key: str,
        timestamp_header: Optional[str] = None,
        nonce_header: Optional[str] = None,
    ) -> Dict:
        findings: List[str] = []
        risk = "INFO"

        if len(secret_key) < 16:
            findings.append("Insufficient HMAC secret length (<16 chars): brute-force feasible")
            risk = "HIGH"

        expected = self._expected(payload_bytes, secret_key)
        received = (signature_header or "").strip().lower()
        if received.startswith("sha256="):
            received = received[7:]
        signature_valid = hmac.compare_digest(expected, received)
        if not signature_valid:
            findings.append("HMAC-SHA256 digest mismatch: payload altered in transit")
            risk = "CRITICAL"

        replay_safe = True
        if timestamp_header:
            try:
                skew = abs(int(time.time()) - int(timestamp_header))
                if skew > self.max_drift:
                    replay_safe = False
                    findings.append(f"Timestamp drift {skew}s exceeds replay window {self.max_drift}s")
                    risk = "HIGH" if risk != "CRITICAL" else risk
            except ValueError:
                replay_safe = False
                findings.append("Malformed timestamp header")

        if nonce_header:
            if nonce_header in self.seen_nonces:
                replay_safe = False
                findings.append("Duplicate nonce: request replay detected")
                risk = "HIGH" if risk != "CRITICAL" else risk
            self.seen_nonces.add(nonce_header)

        if signature_valid and replay_safe:
            status = "VERIFIED_AUTHENTIC"
            if risk != "HIGH":
                risk = "INFO"
        else:
            status = "REJECT / DROP PAYLOAD"

        return {
            "signature_valid": signature_valid,
            "replay_safe": replay_safe,
            "overall_status": status,
            "risk_level": risk,
            "findings_count": len(findings),
            "findings": findings,
            "computed_hash_prefix": expected[:16],
        }

    # ---------- JWT audit ----------
    @staticmethod
    def _b64url_decode(segment: str) -> bytes:
        pad = "=" * (-len(segment) % 4)
        return base64.urlsafe_b64decode(segment + pad)

    def audit_jwt(self, jwt_token: str) -> Dict:
        parts = jwt_token.strip().split(".")
        if len(parts) != 3:
            return {"error": "Invalid JWT structure: token must have exactly 3 dot-separated segments"}

        try:
            header = json.loads(self._b64url_decode(parts[0]))
            payload = json.loads(self._b64url_decode(parts[1]))
        except Exception as exc:  # noqa: BLE001
            return {"error": f"Malformed JWT segments: {exc}"}

        algo = header.get("alg", "unknown")
        vulnerabilities: List[Dict] = []

        if algo == "none" or algo == "":
            vulnerabilities.append({
                "vuln_id": "JWT-CRIT-01",
                "cve": "CVE-2015-9235",
                "severity": "CRITICAL",
                "cvss": 9.8,
                "title": "Unsigned Token / alg:none Acceptance",
                "description": "Token accepts algorithm 'none', allowing arbitrary claim forgery and signature bypass.",
            })

        if algo == "HS256":
            sig = parts[2]
            for weak in WEAK_JWT_SECRETS:
                candidate = hmac.new(weak.encode(), f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
                candidate_b64 = base64.urlsafe_b64encode(candidate).decode().rstrip("=")
                if hmac.compare_digest(candidate_b64, sig):
                    vulnerabilities.append({
                        "vuln_id": "JWT-CRIT-02",
                        "severity": "CRITICAL",
                        "cvss": 9.1,
                        "title": f"Weak HMAC Secret Cracked ('{weak}')",
                        "description": "Symmetric signing key is in a common wordlist; tokens can be forged offline.",
                    })
                    break

        exp = payload.get("exp")
        now = int(time.time())
        if exp is None:
            vulnerabilities.append({
                "vuln_id": "JWT-HIGH-02",
                "severity": "HIGH",
                "cvss": 7.5,
                "title": "Missing Expiration Claim (exp)",
                "description": "Token has infinite validity. A stolen session can never be revoked.",
            })
        elif int(exp) < now:
            vulnerabilities.append({
                "vuln_id": "JWT-INFO-03",
                "severity": "MEDIUM",
                "cvss": 5.3,
                "title": "Expired Token",
                "description": f"Token expired at {exp} (elapsed {now - int(exp)}s ago).",
            })

        if "jti" not in payload:
            vulnerabilities.append({
                "vuln_id": "JWT-MED-04",
                "severity": "MEDIUM",
                "cvss": 5.0,
                "title": "Missing Unique JWT ID (jti)",
                "description": "Token lacks unique identifier required for single-use enforcement and replay protection.",
            })

        if algo and algo != "none" and len(parts[2]) == 0:
            vulnerabilities.append({
                "vuln_id": "JWT-CRIT-05",
                "severity": "CRITICAL",
                "cvss": 9.4,
                "title": "Empty Signature Segment",
                "description": "Signature segment is empty while header declares an algorithm.",
            })

        max_cvss = max([v["cvss"] for v in vulnerabilities], default=0.0)
        if max_cvss >= 9.0:
            overall = "CRITICAL"
        elif max_cvss >= 7.0:
            overall = "HIGH"
        elif max_cvss >= 4.0:
            overall = "MEDIUM"
        else:
            overall = "LOW"

        return {
            "algorithm": algo,
            "type": header.get("typ", "N/A"),
            "subject": payload.get("sub", "N/A"),
            "issuer": payload.get("iss", "N/A"),
            "findings_count": len(vulnerabilities),
            "overall_severity": overall,
            "vulnerabilities": vulnerabilities,
        }
