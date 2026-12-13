# SentinelLite
### Linux Host Security Monitoring & Threat Detection

**Status:** Initial local prototype · **Version:** 0.1.0 · **Platform:** Linux

SentinelLite is a small, read-only Python tool for analysing Linux authentication logs, identifying selected suspicious authentication patterns, and generating structured JSON findings for analyst review.

> **Scope:** Educational portfolio project and log-triage prototype. It is not a production SIEM, EDR, intrusion-prevention system, compliance certification, or proof that a host is secure.

## Why this project exists
SOC analysts collect events, identify suspicious patterns, triage alerts, preserve evidence, and document recommended next steps. SentinelLite demonstrates that workflow on Linux authentication logs using transparent detection rules.

## Current capabilities
- Parse selected SSH and PAM authentication events from syslog-style records.
- Count failed authentication events by source IP.
- Alert when a configurable threshold is reached.
- Flag a successful login from an IP that also has failures in the supplied file.
- Record selected sudo command events as context.
- Export events, findings, severity, rule identifiers, and limitations to JSON.
- Run automated tests using Python's standard library.

## Detection rules
| Rule | Logic | Severity | ATT&CK reference |
|---|---|---|---|
| SL-SSH-001 | Failed SSH/PAM authentication events from one IP meet threshold | High | T1110 |
| SL-SSH-002 | A successful SSH login shares a source IP with failed attempts | Medium | T1110 |

A detection is an investigative lead, not a verdict. NAT, shared networks, test activity, log duplication, and incomplete logs can affect results.

## Requirements
- Linux with Python 3.10+ (developed on Python 3.12)
- Git for version history
- No third-party Python packages

## Quick start
From the repository root:
```bash
python3 src/sentinel.py --log-file samples/auth.log --threshold 5
```
Default report: `reports/sentinel-report.json`.

Choose a report path:
```bash
python3 src/sentinel.py --log-file samples/auth.log --threshold 5 --output reports/lab-run.json
```

Analyse the real host log only when authorized and readable:
```bash
python3 src/sentinel.py --log-file /var/log/auth.log
```
If access is denied, use an approved copy or request an export. Do not weaken log permissions or run with elevated privileges just to bypass access controls.

## Run tests
```bash
python3 -m unittest discover -s tests -v
```

## Architecture
```mermaid
flowchart TD
    A[Authorized auth.log input] --> B[Read-only collector]
    B --> C[Syslog parser]
    C --> D[Event normalization]
    D --> E[Detection rules]
    E --> F{Rule matched?}
    F -->|Yes| G[Severity and context]
    F -->|No| H[Retain event in report]
    G --> I[JSON report]
    H --> I
    I --> J[Analyst triage and documentation]
```

## Repository map
- `src/`: application code
- `tests/`: automated unit tests
- `samples/`: synthetic training logs only
- `docs/`: design, risk, standards mapping, and response procedure
- `reports/`: generated local reports; report JSON is excluded from Git by default

## Security and privacy
- Source logs are opened read-only.
- The tool does not execute commands found in logs.
- The tool does not block IP addresses, change firewall rules, or modify accounts.
- Real logs may contain usernames, IP addresses, hostnames, and other personal or operational data. Keep real reports local and do not commit them.
- Sample IP addresses use documentation-only ranges (RFC 5737).

## Known limitations
- Offline analysis only; no live tailing or agent service.
- Syslog-style text format only; journald export and JSON logs are not yet supported.
- No enforced time-window correlation in version 0.1.0.
- No geo-IP, reputation lookups, threat intelligence, dashboard, or automated containment.
- Rule matches require human validation.

## Roadmap
1. Improve parser coverage and add malformed/rotated log tests.
2. Add time-window correlation and deduplication.
3. Add journald export support without requiring root.
4. Add analyst case notes and evidence hashes.
5. Add optional dashboard only after detection quality is tested.

## Standards references
See [Standards mapping](docs/STANDARDS_MAPPING.md), [Threat model](docs/THREAT_MODEL.md), [Incident response procedure](docs/INCIDENT_RESPONSE.md), and [Ethical scope](docs/ETHICAL_SCOPE.md).

## Portfolio notes
Add your own name, screenshots, test evidence, and a short demonstration recording after reviewing the implementation. Do not claim production deployment, regulatory compliance, or detection coverage that has not been tested.


## Project ownership and AI assistance
Project owner and maintainer: **Adi**. ChatGPT (an AI assistant developed by OpenAI) assisted with drafting and development. This is an independently maintained educational project; OpenAI is not a co-owner, sponsor, maintainer, or endorser. See [AI assistance and attribution](docs/AI_ASSISTANCE.md).
