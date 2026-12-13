# Threat Model

## System and security objective
SentinelLite analyses a local authentication-log file and produces a local report. The objective is to process untrusted log data safely while helping an analyst identify selected suspicious authentication patterns.

## Assets
- Integrity and availability of the Linux host.
- Confidentiality of authentication logs and generated reports.
- Integrity of detection code and test fixtures.
- Accuracy and traceability of findings.

## Trust assumptions
- Operator is authorized to access the supplied log.
- OS and Python runtime are trusted.
- Logs may be malformed, incomplete, duplicated, or contain attacker-controlled content.
- Report directory is controlled by the local user.

## Threats and mitigations
| Threat | Potential impact | Mitigation |
|---|---|---|
| Malicious strings in logs | Code or command injection | Never execute log content; data-only parsing |
| Sensitive data in reports | Privacy disclosure | Keep reports local; ignore report JSON in Git |
| Incomplete or rotated logs | Missed detections | State limitations; validate source and coverage |
| False positives | Wasted analyst time | Treat alerts as leads; require human validation |
| False negatives | Suspicious activity not flagged | Document narrow rule coverage and test boundaries |
| Unauthorized log access | Privacy or policy violation | Require authorization; do not bypass permissions |
| Source regression | Incorrect findings | Unit tests and Git history |

## Out of scope
Kernel compromise detection, malware analysis, network packet inspection, credential recovery, automated blocking, enterprise SIEM integration, and regulatory compliance assessment.

## Risk statement
The prototype is low-impact when used on authorized copies of logs, but reports can contain sensitive operational metadata. Treat them as confidential.
