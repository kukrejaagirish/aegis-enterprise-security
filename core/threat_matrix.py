"""
AEGIS Core: Threat Matrix & BFSI Compliance Correlator
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
Maps findings to RBI BFSI Cyber Security Direction controls and MITRE ATT&CK Enterprise techniques.
"""

from typing import Dict, List

RBI_CONTROL_MAP = {
    "ct": {
        "control": "RBI Annex-1 (3.3) Brand & Domain Protection",
        "reference": "RBI/2016-17/278 Cyber Security Framework",
        "att_ck": "T1583.001 (Acquire Infrastructure: Domains)",
    },
    "iam": {
        "control": "RBI Annex-1 (4.2) Least Privilege & Access Control",
        "reference": "RBI/2016-17/278 + CIS AWS Foundations v3.0",
        "att_ck": "T1078.004 (Valid Accounts: Cloud Accounts)",
    },
    "api": {
        "control": "RBI Digital Payment Security Controls (2021) Ch. IV",
        "reference": "RBI/2020-21/739 + OWASP API Security Top 10",
        "att_ck": "T1565.002 (Data Manipulation: Transmitted Data)",
    },
}


def generate_executive_compliance_summary(ct_alerts: int, iam_alerts: int, api_alerts: int) -> Dict:
    """Weighted risk roll-up. IAM carries the heaviest weight (blast radius)."""
    total = ct_alerts + iam_alerts + api_alerts
    penalty = min(100, (ct_alerts * 12) + (iam_alerts * 20) + (api_alerts * 15))
    score = max(0, 100 - penalty)

    if score >= 90:
        grade = "A+"
    elif score >= 75:
        grade = "B"
    elif score >= 50:
        grade = "C"
    else:
        grade = "F (HIGH RISK)"

    if score >= 80:
        readiness = "AUDIT READY"
    elif score >= 50:
        readiness = "CONDITIONAL (REMEDIATE BEFORE AUDIT)"
    else:
        readiness = "REQUIRES IMMEDIATE ACTION"

    return {
        "overall_grade": grade,
        "compliance_score": f"{score}/100",
        "total_active_threats": total,
        "rbi_readiness": readiness,
        "control_coverage": RBI_CONTROL_MAP,
        "weighting_model": {"ct_alerts": 12, "iam_alerts": 20, "api_alerts": 15},
    }


def build_threat_matrix(ct_report: List[Dict], iam_report: Dict, api_report: Dict) -> List[Dict]:
    """Flatten every module finding into one MITRE/RBI tagged matrix."""
    rows: List[Dict] = []

    for finding in ct_report:
        if finding.get("risk_score", 0) >= 50:
            rows.append({
                "module": "CT-WATCHDOG",
                "finding": finding["domain"],
                "severity": finding["risk_level"],
                "rbi_control": RBI_CONTROL_MAP["ct"]["control"],
                "att_ck": RBI_CONTROL_MAP["ct"]["att_ck"],
            })

    for path in iam_report.get("privilege_escalation_paths", []):
        rows.append({
            "module": "IAM-AUDITOR",
            "finding": path["action"],
            "severity": path["severity"],
            "rbi_control": RBI_CONTROL_MAP["iam"]["control"],
            "att_ck": path["att_ck"],
        })

    for vuln in api_report.get("jwt_vulnerabilities", []):
        rows.append({
            "module": "API-SHIELD",
            "finding": vuln["vuln_id"],
            "severity": vuln["severity"],
            "rbi_control": RBI_CONTROL_MAP["api"]["control"],
            "att_ck": RBI_CONTROL_MAP["api"]["att_ck"],
        })

    return rows
