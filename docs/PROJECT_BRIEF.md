# SentinelLite — Project Brief and Demonstration Guide

## Executive summary
SentinelLite is a local, read-only Linux authentication-log analysis prototype. It demonstrates a compact SOC workflow: ingest authorized logs, normalize security events, apply documented detection rules, generate structured alerts, and hand findings to a human analyst for validation.

## Purpose and problem statement
Authentication logs are a useful source of evidence during investigations. Repeated failed logins and a successful login following failures can justify further review. SentinelLite automates basic pattern recognition so an analyst can spend less time manually searching raw text.

## Intended users and job relevance
- SOC Analyst L1: alert triage, event interpretation, escalation notes.
- Junior Security Analyst: log analysis, detection logic, false-positive awareness.
- Blue Team Intern: Python automation, Linux authentication, structured reporting.
- Incident Response Intern: evidence handling and basic case documentation.

This project is evidence of learning and implementation, not a job guarantee or substitute for operational experience.

## Technology used
| Technology | Role |
|---|---|
| Linux Mint | Host and authentication-log environment |
| Python 3.12 standard library | Parsing, detection, JSON output |
| Regular expressions | Syslog and event extraction |
| JSON | Portable alert/report format |
| unittest | Regression tests |
| Git | Local change history and rollback |
| Markdown + Mermaid | Technical documentation and flow diagrams |

No database, paid service, cloud account, or external Python dependency is required.

## How it works
1. Operator supplies an authorized syslog-style authentication log.
2. Parser extracts supported SSH, PAM, and sudo records.
3. Events are normalized with timestamp, host, type, and available context.
4. Detection rules evaluate repeated authentication failures and successful authentication later in the file.
5. A JSON report records events, alert severity, rule IDs, ATT&CK reference, and recommended analyst validation.
6. Analyst validates context and documents a disposition.

## Architecture
```mermaid
flowchart TD
    A[Authorized Linux authentication log] --> B[Read-only input]
    B --> C[Syslog parser]
    C --> D[Normalized events]
    D --> E[Detection engine]
    E --> F{Detection rule matched?}
    F -->|Yes| G[Alert with severity and context]
    F -->|No| H[Event retained]
    G --> I[JSON report]
    H --> I
    I --> J[Human analyst validation]
    J --> K[Case notes and escalation decision]
```

## Detection flow
```mermaid
flowchart TD
    A[Read log line] --> B{Recognized event?}
    B -->|No| C[Ignore unsupported line]
    B -->|Yes| D[Normalize event]
    D --> E{Failed authentication?}
    E -->|Yes| F[Group by source IP]
    E -->|No| G{Successful SSH or sudo?}
    F --> H{Failure count reaches threshold?}
    H -->|Yes| I[SL-SSH-001 HIGH]
    H -->|No| J[Keep event context]
    G -->|Successful SSH| K[Check earlier failures from same IP]
    G -->|sudo| L[Record command context]
    K -->|Found| M[SL-SSH-002 MEDIUM]
    K -->|Not found| J
    I --> N[Write JSON report]
    M --> N
    L --> N
    J --> N
```

## Detection rules
| ID | Trigger | Severity | ATT&CK |
|---|---|---|---|
| SL-SSH-001 | Configurable count of failed SSH/PAM events from one source IP | High | T1110 |
| SL-SSH-002 | Successful SSH login appears later in file than failures from same IP | Medium | T1110 |

The current threshold is applied across the supplied file, not a rolling time window. File order is used for event sequence. These are intentional documented prototype limitations.

## Demo commands
From `~/Projects/SentinelLite`:
```bash
python3 -m unittest discover -s tests -v
python3 src/sentinel.py --log-file samples/auth.log --threshold 5 --output reports/demo-report.json
python3 -m json.tool reports/demo-report.json | less
```

## Demonstration result
The synthetic sample is designed to produce:
- 8 recognized events: 5 failed SSH logins, 2 successful SSH logins, and 1 sudo command record.
- 2 alerts: one High repeated-authentication-failure alert and one Medium successful-login-after-failures alert.
- No automated containment or system changes.

## Security, privacy, and safe use
- Input logs are opened read-only.
- No shell commands are executed from log content.
- No firewall, account, or service settings are changed.
- Use only logs from systems you own or are authorized to assess.
- Never publish real logs or reports. They can expose usernames, IP addresses, hostnames, and operational metadata.
- Synthetic sample addresses use documentation-only IPv4 ranges.

## Framework alignment
The design is informed by NIST CSF 2.0, CIS Controls v8.1 Control 8 (Audit Log Management), and MITRE ATT&CK T1110 (Brute Force). This is a narrow educational mapping, not a compliance claim or certification.

## Limitations and next development steps
- Add time-window correlation and event deduplication.
- Add journald export support.
- Add parser fixtures for different Linux distributions and log formats.
- Add evidence hashing and analyst case notes.
- Add a dashboard only after rule quality and usability are tested.

## Portfolio evidence checklist
- [ ] Run and capture all unit tests.
- [ ] Demonstrate sample analysis and explain both alerts.
- [ ] Explain why alerts require human validation.
- [ ] Show the architecture and threat model.
- [ ] Explain false positives, false negatives, and current limitations.
- [ ] Review Git history and staged files before any public push.
