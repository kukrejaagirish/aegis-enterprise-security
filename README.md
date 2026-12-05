# AEGIS — Enterprise Cyber Defense & Threat Intelligence Platform

**Real-time BFSI brand protection, cloud IAM escalation detection, and fintech API tamper defence — in one auditable CLI.**

[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-12%20passed-brightgreen)](#test-suite)
[![Compliance](https://img.shields.io/badge/mapped%20to-RBI%20%7C%20CIS%20AWS%20v3.0%20%7C%20OWASP%20API%20Top%2010-6f42c1)](#compliance-mapping)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Built by **[Mr. Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)** — Cybersecurity Researcher, Thane, Maharashtra, India.

---

## Why this exists

Indian BFSI and fintech teams are attacked from three directions at once, and each one is usually owned by a different tool:

1. **Lookalike domains** registered against your brand minutes after a campaign launches — `sbi-kyc-verify-update.xyz` style. Certificate Transparency logs expose these the moment a TLS cert is issued, but almost nobody watches them adversarially.
2. **Cloud IAM drift** — one `"Action": "*"` statement or a leftover `iam:PassRole` turns a support role into full account takeover. CIS benchmarks flag the wildcard, not the escalation *chain*.
3. **Payment webhook and JWT tampering** — a callback amount mutated from ₹25,000 to ₹99,999, or an `alg: none` token accepted by the gateway. The single highest-loss API bug class in Indian fintech.

AEGIS scores all three in one run and rolls them into **one RBI-readable grade** a CISO can hand to an auditor.

**No cloud keys, no API tokens, no telemetry.** Pure Python standard library. Read-only analysis of data you already have.

---

## Live terminal output

### 1. Full audit — executive scorecard

![AEGIS full-audit](assets/screenshot1_cli_overview.png)

### 2. Certificate Transparency brand watchdog

![AEGIS ct-watch](assets/screenshot2_ct_watchdog.png)

### 3. Cloud IAM privilege escalation auditor

![AEGIS iam-audit](assets/screenshot3_iam_auditor.png)

### 4. Fintech API & webhook tamper guard

![AEGIS api-shield](assets/screenshot4_api_shield.png)

### 5. Test suite — 12 / 12 passing

![AEGIS tests](assets/screenshot5_test_suite.png)

---

## Architecture

```
aegis.py                   CLI entrypoint, ANSI reporting, executive scorecard
core/
  ct_watchdog.py           CT log brand-impersonation scoring engine
  iam_auditor.py           IAM policy privilege-escalation static analyser
  api_shield.py            HMAC webhook guard + JWT crypto auditor
  threat_matrix.py         RBI / MITRE ATT&CK correlator and grade roll-up
sample_configs/
  iam_vulnerable_policy.json   3-statement tipping-point policy (wildcard admin + PassRole + public S3)
  iam_hardened_policy.json     least-privilege control case
  webhook_payload_sample.json  ₹25,000 settlement callback
  jwt_sample.txt               alg:none forged admin token
tests/test_suite.py        12 unit tests across all four modules
generate_screenshots.py    re-renders the screenshots from live CLI output
```

### Module 1 — `ct_watchdog.py` (Certificate Transparency)

| Signal | Weight | Technique |
|---|---|---|
| Direct brand token in second-level domain | +55 | Exact `sbi`, `hdfc`, `fatakpay`, `zerodha`, `razorpay` … |
| Typosquat edit distance ≤ 2 from a brand | +40 | Levenshtein against 11 protected BFSI brands |
| Banking lure keywords (`kyc`, `netbanking`, `verify`, `otp` …) | +10–25 | 23-term lexicon |
| Bulletproof TLD (`.xyz .top .icu .cam .rest .loan` …) | +30 | 20-TLD deny list |
| Hyphen-packed label | +5–15 | Spoof-pattern heuristic |
| High Shannon entropy (DGA label) | +15 | bits/char ≥ 3.6 |
| Short-lived DV cert issuer | context | Let's Encrypt / ZeroSSL automation fingerprint |

**Homoglyph normalisation** folds Cyrillic `а е о р с`, digit substitutions (`0→o`, `1→l`, `3→e`), and `rn→m`, `vv→w` before scoring — so `fаtаkpаy-secure-loan.cam` (Cyrillic *a*) is caught as FatakPay, not treated as a random string.

### Module 2 — `iam_auditor.py` (Cloud IAM)

Nine privilege-escalation primitives, each mapped to a MITRE technique and a CVSS base score:

| Action | CVSS | MITRE ATT&CK |
|---|---|---|
| `iam:AttachUserPolicy` / `iam:PutUserPolicy` | 9.4 | T1098 Account Manipulation |
| `iam:UpdateAssumeRolePolicy` | 9.2 | T1098 Account Manipulation |
| `iam:CreateAccessKey` | 9.1 | T1078.004 Valid Accounts: Cloud |
| `iam:PassRole` | 9.0 | T1548 Abuse Elevation Control |
| `iam:CreateLoginProfile` / `iam:UpdateLoginProfile` | 8.8 | T1098.001 Additional Credentials |
| `iam:AddUserToGroup` | 8.4 | T1098 Account Manipulation |
| `sts:AssumeRole` | 7.8 | T1550.001 Alternate Auth Material |

A full `"Action": "*"` statement is expanded into **every** vector it implies rather than reported as one bland wildcard — because that is what an attacker actually gets. The auditor also flags `Principal: "*"` (anonymous access) and emits a ready-to-apply least-privilege remediation policy.

### Module 3 — `api_shield.py` (Fintech API & webhooks)

- **HMAC-SHA256 verification** via `hmac.compare_digest` — constant time, no short-circuit timing oracle.
- **Replay defence** — timestamp drift window (default 300 s) plus a consumed-nonce set for idempotency.
- **Tamper detection** — a mutated amount or merchant ID breaks the digest and the payload is rejected, not logged and processed.
- **JWT audit** — `alg: none` acceptance (CVE-2015-9235 class), empty signature segment, weak HS256 secret brute-forced from a wordlist, missing `exp`, missing `jti`, plus base64url decoding of both header and claims for evidence.

### Module 4 — `threat_matrix.py`

Weighted roll-up: domain lures cost 12 points each, IAM findings 20 (largest blast radius), API findings 15. Grade bands `A+ / B / C / F`, mapped to `AUDIT READY`, `CONDITIONAL`, or `REQUIRES IMMEDIATE ACTION`, with each module tied to its RBI control clause.

---

<a id="test-suite"></a>
## Quickstart

```bash
git clone https://github.com/kukrejaagirish/aegis-enterprise-security.git
cd aegis-enterprise-security

# everything at once
./aegis.py full-audit

# individual modules
./aegis.py ct-watch                                  # sample BFSI lure stream
./aegis.py ct-watch --domain hdfc-netbanking-alert.top
./aegis.py iam-audit --policy sample_configs/iam_vulnerable_policy.json
./aegis.py iam-audit --policy sample_configs/iam_hardened_policy.json   # control case
./aegis.py api-shield

# tests
python3 tests/test_suite.py -v
```

Python 3.9+ and nothing else. `pip install -r requirements.txt` is only needed if you want to re-render the screenshots (Pillow).

### Control case — hardened policy passes clean

```bash
$ ./aegis.py iam-audit --policy sample_configs/iam_hardened_policy.json
Compliance: PASS (ALIGNED WITH CIS AWS FOUNDATIONS v3.0)
Findings: 0
[*] No remediation required: policy already enforces least privilege.
```

### Exit behaviour on the vulnerable sample

| Module | Findings | Verdict |
|---|---|---|
| CT watchdog | 5 lures / 6 certs | 5 brand-perfect fakes at score 100 |
| IAM auditor | 19 | `FAIL (VIOLATES CIS AWS BENCHMARK 1.16 & 1.22)`, max CVSS 9.4 |
| API shield | 4 | replay rejected, tampered amount rejected, `alg:none` accepted by gateway |
| **Aggregate** | **28** | **F (HIGH RISK) · 0/100 · REQUIRES IMMEDIATE ACTION** |

---

<a id="compliance-mapping"></a>
## Compliance mapping

| AEGIS module | RBI control | External benchmark |
|---|---|---|
| CT watchdog | RBI Cyber Security Framework Annex-1 (3.3) brand & domain protection | APWG anti-phishing practice |
| IAM auditor | RBI Annex-1 (4.2) least privilege & access control | CIS AWS Foundations v3.0 §1.15–1.22 |
| API shield | RBI Digital Payment Security Controls (2021) Ch. IV | OWASP API Security Top 10 (2023) API2 / API5 / API8 |
| Threat matrix | Unified evidence pack for RBI inspection | MITRE ATT&CK Enterprise & Cloud |

---

## Design notes and honest limits

- **Static analysis, not live cloud calls.** `iam-audit` reads a policy document. It will not discover policies for you; feed it `aws iam get-policy-version` output or your IaC.
- **CT watchdog scores, it does not crawl.** It consumes certificate records (domain + issuer). Wire it to `crt.sh`, CertStream, or your SIEM's CT feed for live ingest — the scoring logic is the deliverable here.
- **Brand list is intentionally Indian-BFSI-first** (SBI, HDFC, ICICI, Axis, Kotak, FatakPay, Zerodha, Razorpay, PhonePe, Paytm, Groww). Add yours in `PROTECTED_BRANDS`.
- **The sample data is synthetic.** Every domain, policy and token in `sample_configs/` is fabricated for demonstration. No production system was tested.
- **JWT secret brute force is a 12-word demo list**, enough to prove the class of bug (`secret`, `changeme`, `fatakpay` …) but not a real cracking engine.
- **Defensive tooling only.** Use it on infrastructure you own or are authorised to assess.

---

## Roadmap

- CertStream websocket consumer for true real-time CT ingest
- AWS `get-account-authorization-details` fan-out so a whole account is audited in one call
- SARIF output so findings land in GitHub code scanning
- PDF evidence pack for RBI inspection submissions

---

## Author

**Mr. Girish Ramesh Kukreja**
Cybersecurity Researcher · Thane, Maharashtra, India

- LinkedIn — [girish-ramesh-kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)
- GitHub — [@kukrejaagirish](https://github.com/kukrejaagirish)

Working on brand-abuse detection, cloud attack paths, and payment API hardening for Indian financial services.

## License

MIT © 2026 Mr. Girish Ramesh Kukreja — see [LICENSE](LICENSE).
