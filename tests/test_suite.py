"""
AEGIS Test Suite — Core Cyber Defense & Threat Intelligence Modules
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
Standards: RBI BFSI Cyber Security Direction, CIS AWS Foundations v3.0, OWASP API Top 10
"""

import hashlib
import hmac
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.ct_watchdog import CTWatchdog, calculate_entropy, normalize_homoglyphs
from core.iam_auditor import CloudIAMAuditor
from core.api_shield import FintechAPIShield
from core.threat_matrix import generate_executive_compliance_summary


class TestCTWatchdog(unittest.TestCase):
    def setUp(self):
        self.watchdog = CTWatchdog()

    def test_homoglyph_normalization(self):
        cyrillic_brand = "fаtаkpаy"  # Cyrillic 'a' characters
        self.assertEqual(normalize_homoglyphs(cyrillic_brand), "fatakpay")

    def test_phishing_domain_detection(self):
        result = self.watchdog.analyze_domain("sbi-kyc-verify-update.xyz")
        self.assertFalse(result["is_legitimate"])
        self.assertEqual(result["matched_brand"], "State Bank of India")
        self.assertGreaterEqual(result["risk_score"], 75)
        self.assertIn("High-risk bulletproof TLD: .xyz", result["triggers"])

    def test_legitimate_domain_has_no_brand(self):
        result = self.watchdog.analyze_domain("legitimate-portal-internal.corp")
        self.assertLess(result["risk_score"], 50)
        self.assertEqual(result["matched_brand"], "Generic Target")

    def test_entropy_flags_dga(self):
        self.assertGreater(calculate_entropy("x8q9z3w21pkm0a9b"),
                           calculate_entropy("google"))


class TestCloudIAMAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = CloudIAMAuditor()

    def test_vulnerable_policy_detection(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["iam:CreateAccessKey", "s3:*"],
                "Resource": "*",
            }],
        }
        report = self.auditor.audit_policy(policy)
        self.assertGreater(report["findings_count"], 0)
        self.assertIn("iam:CreateAccessKey",
                      [p["action"] for p in report["privilege_escalation_paths"]])
        self.assertIn("FAIL", report["compliance_status"])
        self.assertTrue(report["wildcard_resource_detected"])

    def test_hardened_policy_clean(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": "arn:aws:s3:::my-bucket/path/*",
            }],
        }
        report = self.auditor.audit_policy(policy)
        self.assertEqual(report["findings_count"], 0)
        self.assertEqual(len(report["privilege_escalation_paths"]), 0)
        self.assertIn("PASS", report["compliance_status"])

    def test_anonymous_principal_flagged(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::kyc/*",
            }],
        }
        report = self.auditor.audit_policy(policy)
        self.assertEqual(len(report["anonymous_principals"]), 1)


class TestFintechAPIShield(unittest.TestCase):
    def setUp(self):
        self.shield = FintechAPIShield()
        self.secret = "fatakpay_webhook_secret_key_prod_2026"

    def test_jwt_alg_none_vulnerability(self):
        token = ("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0."
                 "eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.")
        report = self.shield.audit_jwt(token)
        self.assertEqual(report["overall_severity"], "CRITICAL")
        self.assertTrue(any(v["vuln_id"] == "JWT-CRIT-01" for v in report["vulnerabilities"]))

    def test_valid_webhook_signature_accepted(self):
        payload = b'{"event":"payment_completed","amount":5000}'
        sig = hmac.new(self.secret.encode(), payload, hashlib.sha256).hexdigest()
        report = self.shield.audit_webhook_request(
            payload, sig, self.secret,
            timestamp_header=str(int(time.time())), nonce_header="abc123",
        )
        self.assertTrue(report["signature_valid"])
        self.assertEqual(report["overall_status"], "VERIFIED_AUTHENTIC")

    def test_tampered_payload_rejected(self):
        payload = b'{"amount":25000}'
        sig = hmac.new(self.secret.encode(), payload, hashlib.sha256).hexdigest()
        report = self.shield.audit_webhook_request(
            b'{"amount":99999}', sig, self.secret, timestamp_header=str(int(time.time())),
        )
        self.assertFalse(report["signature_valid"])
        self.assertEqual(report["overall_status"], "REJECT / DROP PAYLOAD")


class TestThreatMatrix(unittest.TestCase):
    def test_clean_org_scores_top_grade(self):
        summary = generate_executive_compliance_summary(0, 0, 0)
        self.assertEqual(summary["overall_grade"], "A+")
        self.assertEqual(summary["rbi_readiness"], "AUDIT READY")

    def test_compromised_org_requires_action(self):
        summary = generate_executive_compliance_summary(2, 3, 2)
        self.assertEqual(summary["rbi_readiness"], "REQUIRES IMMEDIATE ACTION")
        self.assertEqual(summary["total_active_threats"], 7)


if __name__ == "__main__":
    unittest.main(verbosity=2)
