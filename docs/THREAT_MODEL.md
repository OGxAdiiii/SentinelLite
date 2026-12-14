# SentinelLite 2.0 Threat Model

## System objective
Safely analyze authorized endpoint event records and surface selected suspicious patterns for human validation.

## Assets
- Confidentiality of endpoint logs and generated reports.
- Integrity of source code, rules and evidence references.
- Availability and integrity of the local host.
- Accuracy and traceability of detection findings.

## Trust assumptions
- Operator is authorized to read the source.
- OS, Python runtime and PowerShell are trusted.
- Event records can be malformed, duplicated, incomplete, localized or attacker-controlled.
- Reports may contain personal and operational data.

## Threats and mitigations
| Threat | Mitigation |
|---|---|
| Malicious text in logs | Parse as data; never execute event content |
| Report disclosure | Keep reports local; restrict access; exclude generated JSON from Git |
| Incomplete audit sources | Report limitations and missing-source errors |
| Excessive privileges | Read-only collection; do not self-elevate |
| False positives | Human validation and documented false-positive scenarios |
| False negatives | Narrow scope and explicit limitations |
| Malformed exports | Input validation and parser tests |
| Checkpoint corruption | Validate state; fail safely and allow controlled replay |

## Out of scope
Kernel compromise detection, malware behavior analysis, network packet inspection, credential recovery, automatic containment, enterprise SIEM integration, Windows live subscription and regulatory compliance certification.
