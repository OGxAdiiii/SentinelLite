# Standards and Framework Mapping

## Important interpretation
This project is **informed by** selected security framework outcomes. It is not audited, certified, or declared compliant with NIST, CIS, ISO/IEC 27001, or any law or regulation. A small lab tool cannot establish organizational compliance.

## NIST Cybersecurity Framework 2.0
| CSF function | Project relationship | Evidence |
|---|---|---|
| Govern | Document scope, ownership, and safe-use boundaries | README and ethical scope |
| Identify | Define monitored asset and log source | Architecture and input selection |
| Protect | Preserve least privilege; read logs without modifying them | Read-only design and permission handling |
| Detect | Identify selected authentication anomalies | SL-SSH-001 and SL-SSH-002 |
| Respond | Provide analyst validation and next steps | Incident response procedure |
| Recover | Outside current technical scope; record lessons and improve rules | Roadmap and post-incident notes |

## CIS Critical Security Controls v8.1
- **Control 8: Audit Log Management.** Consumes an audit-log source and demonstrates basic event review and alerting. It does not provide enterprise-wide collection, secure retention, access governance, or continuous review.
- **Control 13: Network Monitoring and Defense.** Only a narrow host authentication-log use case is addressed; this is not network traffic monitoring or a full defense capability.
- **Control 17: Incident Response Management.** The runbook demonstrates a small part of analyst triage and documentation, not a complete organizational incident-response program.

## MITRE ATT&CK
- **T1110 – Brute Force:** behaviour reference for repeated authentication failures. The rule does not prove an attacker is present.
- A successful login after failures may warrant investigation but is not independently proof of account compromise.

## Evidence expected in a portfolio review
1. Source code and readable detection logic.
2. Unit-test output.
3. Synthetic input log and generated example report.
4. Architecture and threat-model documentation.
5. Sample incident ticket with evidence, uncertainty, and recommended validation.

## Official references
- NIST CSF 2.0: https://www.nist.gov/cyberframework
- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- CIS Controls v8.1: https://www.cisecurity.org/controls
- MITRE ATT&CK T1110: https://attack.mitre.org/techniques/T1110/
