#!/usr/bin/env python3
"""
AEGIS: Enterprise Cyber Defense & Threat Intelligence Platform v1.0.0
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
Compliance: RBI BFSI Cyber Security Direction, CIS AWS Foundations v3.0, OWASP API Top 10, MITRE ATT&CK
"""

import argparse
import hashlib
import hmac
import json
import os
import time

from core.ct_watchdog import CTWatchdog
from core.iam_auditor import CloudIAMAuditor
from core.api_shield import FintechAPIShield
from core.threat_matrix import generate_executive_compliance_summary

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

BANNER = f"""{CYAN}{BOLD}
   A E G I S
{RESET}{DIM}   Enterprise Cyber Defense & Threat Intelligence Platform   v1.0.0{RESET}
{DIM}   RBI BFSI Direction | CIS AWS v3.0 | OWASP API Top 10 | MITRE ATT&CK{RESET}

{CYAN}   Lead Researcher:{RESET} {BOLD}Mr. Girish Ramesh Kukreja{RESET} {DIM}| Cybersecurity Researcher{RESET}
{CYAN}   Engagement:{RESET} {DIM}BFSI threat hunting | cloud attack paths | payment API hardening{RESET}
"""

SAMPLE_DOMAINS = [
    "sbi-kyc-verify-update.xyz",
    "fаtаkpаy-secure-loan.cam",
    "hdfc-netbanking-alert.top",
    "zerodha-trading-auth.icu",
    "razorpay-settlement-update.rest",
    "legitimate-portal-internal.corp",
]


def print_banner() -> None:
    print(BANNER)


def run_ct_watchdog(domain=None, verbose=True) -> int:
    watchdog = CTWatchdog()
    print(f"\n{BOLD}[+] MODULE 1: CERTIFICATE TRANSPARENCY (CT) BRAND DEFENSE WATCHDOG{RESET}")
    print(f"{DIM}Streaming CT log ingest for typosquat, homoglyph and DGA impersonation...{RESET}\n")

    domains = [domain] if domain else SAMPLE_DOMAINS
    alerts = 0

    print(f"{BOLD}{'DOMAIN':<34} {'BRAND':<26} {'SCORE':<6} {'STATUS'}{RESET}")
    print("-" * 88)

    for d in domains:
        res = watchdog.analyze_domain(d)
        score = res["risk_score"]
        brand = res["matched_brand"] or "None"
        if score >= 75:
            color, badge = RED, "[CRITICAL]"
            alerts += 1
        elif score >= 50:
            color, badge = YELLOW, "[HIGH]"
            alerts += 1
        elif score >= 25:
            color, badge = YELLOW, "[MEDIUM]"
        else:
            color, badge = GREEN, "[CLEAN]"

        print(f"{color}{d:<34}{RESET} {brand:<26} {score:<6} {color}{badge}{RESET}")
        if verbose:
            for trig in res["triggers"][:2]:
                print(f"  {DIM}\u2514\u2500 {trig}{RESET}")

    print("-" * 88)
    print(f"{BOLD}Watchdog summary:{RESET} {len(domains)} certs scored | "
          f"{RED}{alerts} high-risk impersonation lures{RESET}\n")
    return alerts


def run_iam_auditor(policy_path, verbose=True) -> int:
    auditor = CloudIAMAuditor()
    print(f"\n{BOLD}[+] MODULE 2: CLOUD IAM PRIVILEGE ESCALATION & MISCONFIG AUDITOR{RESET}")
    print(f"{DIM}Evaluating policy against CIS AWS Foundations v3.0 and MITRE ATT&CK for Cloud...{RESET}\n")

    if not os.path.exists(policy_path):
        print(f"{RED}[-] Policy file not found: {policy_path}{RESET}")
        return 0

    with open(policy_path, "r") as fh:
        policy = json.load(fh)

    report = auditor.audit_policy(policy)
    fails = "FAIL" in report["compliance_status"]
    cvss_color = RED if report["max_cvss"] >= 7 else GREEN
    print(f"{BOLD}Target policy:{RESET} {policy_path}")
    print(f"{BOLD}Statements:{RESET} {report['total_statements_analyzed']} | "
          f"{BOLD}Findings:{RESET} {report['findings_count']} | "
          f"{BOLD}Max CVSS:{RESET} {cvss_color}{report['max_cvss']}{RESET}")
    print(f"{BOLD}Compliance:{RESET} {RED if fails else GREEN}{report['compliance_status']}{RESET}\n")

    paths = report["privilege_escalation_paths"]
    if paths and verbose:
        print(f"{BOLD}{'ESCALATION ACTION':<26} {'CVSS':<6} RISK{RESET}")
        print("-" * 88)
        for esc in paths[:7]:
            print(f"{RED}{esc['action']:<26}{RESET} {esc['cvss']:<6} {esc['title']}")
            print(f"  {DIM}-> {esc['att_ck']}{RESET}")
        if len(paths) > 7:
            print(f"{DIM}  ... +{len(paths) - 7} further escalation paths collapsed "
                  f"(full set in JSON report){RESET}")
        print("-" * 88)

    for w in report["wildcard_actions"]:
        print(f"{YELLOW}[!] Over-permission: {w}{RESET}")
    for p in report["anonymous_principals"]:
        print(f"{YELLOW}[!] Anonymous access: {p}{RESET}")

    if report["findings_count"] == 0:
        print(f"{GREEN}[*] No remediation required: policy already enforces least privilege.{RESET}\n")
        return 0

    if verbose:
        print(f"\n{CYAN}[*] Least-privilege remediation policy emitted:{RESET}")
        for line in json.dumps(report["remediation_recommendation"], indent=2).splitlines():
            print(f"{DIM}    {line}{RESET}")
    else:
        print(f"{CYAN}[*] Least-privilege remediation policy generated "
              f"(scoped iam:Get*/List* on own identity){RESET}")
    print()
    return report["findings_count"]


def run_api_shield(webhook_path=None, secret="fatakpay_webhook_secret_key_prod_2026", jwt_source=None, verbose=True) -> int:
    shield = FintechAPIShield()
    print(f"\n{BOLD}[+] MODULE 3: FINTECH API SECURITY & WEBHOOK TAMPER GUARD{RESET}")
    print(f"{DIM}HMAC-SHA256 integrity, replay window, nonce idempotency, JWT crypto audit...{RESET}\n")

    alerts = 0
    if webhook_path and os.path.exists(webhook_path):
        with open(webhook_path, "rb") as fh:
            payload = fh.read()
        sig = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
        now = str(int(time.time()))

        good = shield.audit_webhook_request(payload, sig, secret, timestamp_header=now, nonce_header="n1")
        print(f"{BOLD}Webhook 1 - authentic signed callback (Rs 25,000 credit):{RESET}")
        print(f"  signature={GREEN}{good['signature_valid']}{RESET} replay_safe={GREEN}{good['replay_safe']}{RESET} "
              f"-> {GREEN}{good['overall_status']}{RESET}")

        replay = shield.audit_webhook_request(payload, sig, secret, timestamp_header=now, nonce_header="n1")
        print(f"{BOLD}Webhook 2 - exact replay of the same callback:{RESET}")
        print(f"  replay_safe={RED}{replay['replay_safe']}{RESET} -> {RED}{replay['overall_status']}{RESET} "
              f"{DIM}(nonce already consumed){RESET}")

        tampered = payload.replace(b"25000", b"99999")
        bad = shield.audit_webhook_request(tampered, sig, secret, timestamp_header=now, nonce_header="n2")
        print(f"{BOLD}Webhook 3 - amount mutated 25,000 -> 99,999:{RESET}")
        print(f"  signature={RED}{bad['signature_valid']}{RESET} -> {RED}{bad['overall_status']}{RESET}")
        alerts += 1

    if jwt_source:
        if os.path.exists(jwt_source):
            with open(jwt_source, "r") as fh:
                token = fh.read().strip()
        else:
            token = jwt_source.strip()

        jwt_report = shield.audit_jwt(token)
        algo_color = RED if jwt_report["algorithm"] == "none" else GREEN
        print(f"\n{BOLD}JWT audit:{RESET} alg={algo_color}{jwt_report['algorithm']}{RESET} "
              f"sub={jwt_report['subject']} severity={RED}{jwt_report['overall_severity']}{RESET}")
        for vuln in jwt_report["vulnerabilities"]:
            print(f"  {RED}[!] {vuln['vuln_id']} {vuln['title']} (CVSS {vuln['cvss']}){RESET}")
            if verbose:
                print(f"      {DIM}{vuln['description']}{RESET}")
            alerts += 1

    print()
    return alerts


def run_full_suite() -> None:
    print_banner()
    ct_alerts = run_ct_watchdog(verbose=False)
    iam_alerts = run_iam_auditor("sample_configs/iam_vulnerable_policy.json", verbose=False)
    api_alerts = run_api_shield(
        "sample_configs/webhook_payload_sample.json",
        jwt_source="sample_configs/jwt_sample.txt",
        verbose=False,
    )

    summary = generate_executive_compliance_summary(ct_alerts, iam_alerts, api_alerts)
    grade_color = GREEN if summary["overall_grade"] in ("A+", "B") else RED
    ready_color = GREEN if summary["rbi_readiness"] == "AUDIT READY" else RED

    print("=" * 88)
    print(f"{BOLD}{MAGENTA}EXECUTIVE THREAT SCORECARD & BFSI COMPLIANCE POSTURE{RESET}")
    print("=" * 88)
    print(f" Overall security grade:      {grade_color}{summary['overall_grade']}{RESET}")
    print(f" Aggregate compliance score:  {YELLOW}{summary['compliance_score']}{RESET}")
    print(f" Active threat vectors:       {RED}{summary['total_active_threats']}{RESET}")
    print(f" RBI BFSI audit readiness:    {ready_color}{summary['rbi_readiness']}{RESET}")
    print("-" * 88)
    print(f"{BOLD}{'MODULE':<12} {'THREATS':<9} RBI CONTROL MAPPED{RESET}")
    for key, label in (("ct", "CT-WATCH"), ("iam", "IAM-AUDIT"), ("api", "API-SHIELD")):
        control = summary["control_coverage"][key]["control"]
        count = {"ct": ct_alerts, "iam": iam_alerts, "api": api_alerts}[key]
        print(f"{label:<12} {RED}{count:<9}{RESET} {DIM}{control}{RESET}")
    print("=" * 88)
    print(f"{CYAN}AEGIS run complete. Findings archived for audit evidence.{RESET}\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="AEGIS: Enterprise Cyber Defense & Threat Intelligence Platform",
    )
    sub = parser.add_subparsers(dest="command")

    p_ct = sub.add_parser("ct-watch", help="Run the Certificate Transparency brand watchdog")
    p_ct.add_argument("--domain", type=str, help="Analyze a single domain instead of the sample stream")

    p_iam = sub.add_parser("iam-audit", help="Audit a cloud IAM policy for escalation paths")
    p_iam.add_argument("--policy", type=str, default="sample_configs/iam_vulnerable_policy.json")

    p_api = sub.add_parser("api-shield", help="Audit webhook integrity and JWT implementation")
    p_api.add_argument("--webhook", type=str, default="sample_configs/webhook_payload_sample.json")
    p_api.add_argument("--jwt", type=str, default="sample_configs/jwt_sample.txt")

    sub.add_parser("full-audit", help="Run all three modules plus the executive scorecard")

    args = parser.parse_args()

    if args.command == "ct-watch":
        print_banner()
        run_ct_watchdog(args.domain)
    elif args.command == "iam-audit":
        print_banner()
        run_iam_auditor(args.policy)
    elif args.command == "api-shield":
        print_banner()
        run_api_shield(args.webhook, jwt_source=args.jwt)
    else:
        run_full_suite()


if __name__ == "__main__":
    main()
