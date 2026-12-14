# SentinelLite 2.0 — Project Brief

## Executive summary
SentinelLite 2.0 is an educational cross-platform endpoint security log analysis application. It collects selected Linux authentication records or Windows Security Event Log events, normalizes them into a shared schema, applies transparent detection rules, and produces local reports for human review.

## Problem statement
SOC analysts need to ingest endpoint telemetry, recognize suspicious patterns, validate context and document findings. SentinelLite demonstrates this workflow with small, explainable rules and synthetic fixtures.

## Intended roles
- SOC Analyst L1: authentication event triage and alert validation.
- Junior Security Analyst: log normalization, rule testing and reporting.
- Blue Team Intern: Python automation and endpoint telemetry fundamentals.

The project demonstrates learning and implementation; it is not a job guarantee or substitute for production experience.

## Technology
| Technology | Role |
|---|---|
| Python 3.11+ | Application and shared analysis engine |
| Linux syslog | SSH, PAM and sudo source data |
| PowerShell Get-WinEvent | Windows Security Event Log collection |
| JSON | Exported Windows fixtures and reports |
| TOML | Configuration using Python standard library |
| unittest / pytest | Automated tests |
| Git | Source history |
| Markdown / Mermaid | Architecture and security documentation |

## Workflow
1. Read an authorized local event source or supplied export.
2. Parse platform-specific records.
3. Normalize available fields into a shared schema.
4. Evaluate thresholds and time-window correlations.
5. Generate rule-based alerts with context and recommended investigation.
6. Produce a local JSON report for analyst validation.

## Detection coverage
SL-AUTH-001 repeated authentication failures; SL-AUTH-002 successful authentication after repeated failures; SL-PRIV-001 privileged activity; SL-USER-001 account creation; SL-USER-002 privileged group addition; SL-PROC-001 selected process command indicators; SL-SERVICE-001 service installation; SL-LOG-001 Security audit log cleared.

## Safe scope
Read-only collection. No automatic blocking, account changes, service modifications, firewall changes, credential collection, audit-policy changes or network transmission. Alerts are investigative leads, not proof of compromise.

## Current limitations
Windows live monitoring, journald-native collection, durable rolling state across monitor restarts, deduplication, robust localized Windows XML parsing and real Windows integration tests remain future work. See docs/LIMITATIONS.md.

## Demonstration
```bash
PYTHONPATH=src python -m sentinel status
PYTHONPATH=src python -m sentinel analyze --input samples/auth.log --output /tmp/linux-report.json
PYTHONPATH=src python -m sentinel analyze --input samples/windows/security.json --output /tmp/windows-report.json
PYTHONPATH=src python -m unittest discover -s tests -v
```
