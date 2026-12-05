"""
AEGIS Core: Cloud IAM Privilege Escalation & Policy Misconfiguration Auditor
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
Compliance: CIS AWS Foundations Benchmark v3.0, MITRE ATT&CK for Cloud
"""

import json
from typing import Any, Dict, List

PRIV_ESC_VECTORS = {
    "iam:CreateAccessKey": {
        "title": "Arbitrary IAM Access Key Generation",
        "att_ck": "T1078.004 (Valid Accounts: Cloud Accounts)",
        "severity": "CRITICAL",
        "cvss": 9.1,
    },
    "iam:CreateLoginProfile": {
        "title": "Console Login Profile Injection",
        "att_ck": "T1098.001 (Account Manipulation: Additional Credentials)",
        "severity": "CRITICAL",
        "cvss": 8.8,
    },
    "iam:UpdateLoginProfile": {
        "title": "Console Password Reset Override",
        "att_ck": "T1098.001 (Account Manipulation: Additional Credentials)",
        "severity": "CRITICAL",
        "cvss": 8.8,
    },
    "iam:AttachUserPolicy": {
        "title": "Direct Administrative Policy Attachment (User)",
        "att_ck": "T1098 (Account Manipulation)",
        "severity": "CRITICAL",
        "cvss": 9.4,
    },
    "iam:PutUserPolicy": {
        "title": "Inline Administrative Policy Injection",
        "att_ck": "T1098 (Account Manipulation)",
        "severity": "CRITICAL",
        "cvss": 9.4,
    },
    "iam:PassRole": {
        "title": "Service Role Passing & Code Execution Escalation",
        "att_ck": "T1548 (Abuse Elevation Control Mechanism)",
        "severity": "HIGH",
        "cvss": 9.0,
    },
    "sts:AssumeRole": {
        "title": "Unconstrained Lateral & Vertical Role Assumption",
        "att_ck": "T1550.001 (Use Alternate Authentication Material)",
        "severity": "HIGH",
        "cvss": 7.8,
    },
    "iam:UpdateAssumeRolePolicy": {
        "title": "Trust Policy Rewrite to Attacker Principal",
        "att_ck": "T1098 (Account Manipulation)",
        "severity": "CRITICAL",
        "cvss": 9.2,
    },
    "iam:AddUserToGroup": {
        "title": "Privileged Group Membership Escalation",
        "att_ck": "T1098 (Account Manipulation)",
        "severity": "HIGH",
        "cvss": 8.4,
    },
}


class CloudIAMAuditor:
    """Static analysis of IAM policy documents for escalation and over-permission."""

    def audit_policy(self, policy_data: Any) -> Dict:
        if isinstance(policy_data, str):
            try:
                policy = json.loads(policy_data)
            except Exception as exc:  # noqa: BLE001
                return {"error": f"Failed to parse JSON: {exc}"}
        else:
            policy = policy_data

        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        escalation_paths: List[Dict] = []
        wildcard_actions: List[str] = []
        anonymous_principals: List[str] = []
        wildcard_resource = False
        max_cvss = 0.0

        for idx, stmt in enumerate(statements):
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]

            for res in resources:
                if res == "*":
                    wildcard_resource = True

            principal = stmt.get("Principal")
            if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                anonymous_principals.append(f"Statement[{idx}]: public/anonymous principal")

            for action in actions:
                if action == "*":
                    wildcard_actions.append(f"Statement[{idx}]: Full administrator wildcard Action: '*'")
                elif action.endswith(":*"):
                    wildcard_actions.append(f"Statement[{idx}]: Prefix wildcard '{action}'")

                matched = PRIV_ESC_VECTORS.get(action)
                if not matched and action == "*":
                    # A full wildcard implies every escalation vector
                    for vec_action, meta in PRIV_ESC_VECTORS.items():
                        escalation_paths.append({
                            "action": vec_action,
                            "title": meta["title"],
                            "att_ck": meta["att_ck"],
                            "severity": meta["severity"],
                            "cvss": meta["cvss"],
                            "statement_index": idx,
                        })
                        max_cvss = max(max_cvss, meta["cvss"])
                    continue
                if matched:
                    escalation_paths.append({
                        "action": action,
                        "title": matched["title"],
                        "att_ck": matched["att_ck"],
                        "severity": matched["severity"],
                        "cvss": matched["cvss"],
                        "statement_index": idx,
                    })
                    max_cvss = max(max_cvss, matched["cvss"])

        findings_count = len(escalation_paths) + len(wildcard_actions) + len(anonymous_principals)
        if wildcard_resource:
            findings_count += 1

        if max_cvss >= 9.0:
            overall = "CRITICAL"
        elif max_cvss >= 7.0:
            overall = "HIGH"
        elif max_cvss >= 4.0:
            overall = "MEDIUM"
        else:
            overall = "LOW"

        if findings_count == 0:
            compliance = "PASS (ALIGNED WITH CIS AWS FOUNDATIONS v3.0)"
        elif wildcard_actions or anonymous_principals:
            compliance = "FAIL (VIOLATES CIS AWS BENCHMARK 1.16 & 1.22)"
        else:
            compliance = "FAIL (VIOLATES CIS AWS BENCHMARK 1.15: LEAST PRIVILEGE)"

        remediation = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AegisHardenedScopedAccess",
                    "Effect": "Allow",
                    "Action": ["iam:Get*", "iam:List*"],
                    "Resource": "arn:aws:iam::ACCOUNT_ID:user/${aws:username}",
                }
            ],
        }

        return {
            "policy_version": policy.get("Version", "unspecified"),
            "total_statements_analyzed": len(statements),
            "findings_count": findings_count,
            "overall_severity": overall,
            "max_cvss": max_cvss,
            "compliance_status": compliance,
            "privilege_escalation_paths": escalation_paths,
            "wildcard_actions": wildcard_actions,
            "anonymous_principals": anonymous_principals,
            "wildcard_resource_detected": wildcard_resource,
            "remediation_recommendation": remediation,
        }
