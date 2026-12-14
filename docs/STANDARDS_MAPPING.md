# Standards, Frameworks, and Indian Regulatory Context

## Important interpretation
This project is **informed by** selected security framework outcomes. It is not audited, certified, or declared compliant with NIST, CIS, ISO/IEC 27001, CERT-In directions, the IT Act, or the DPDP Act. A small educational tool cannot establish organizational compliance. Applicability depends on the organization, data, service, and legal facts.

## NIST Cybersecurity Framework 2.0
| CSF function | Project relationship | Evidence |
|---|---|---|
| Govern | Document scope, ownership, and safe-use boundaries | README and ethical scope |
| Identify | Define monitored asset and log source | Architecture and input selection |
| Protect | Preserve least privilege; read logs without modifying them | Read-only design and permission handling |
| Detect | Identify selected Linux and Windows endpoint event patterns | SL-AUTH-001, SL-AUTH-002 and Windows account/privilege/audit rules |
| Respond | Provide analyst validation and next steps | Incident response procedure |
| Recover | Outside current technical scope; record lessons and improve rules | Roadmap and post-incident notes |

## CIS Critical Security Controls v8.1
- **Control 8: Audit Log Management.** Consumes an audit-log source and demonstrates basic event review and alerting. It does not provide enterprise-wide collection, secure retention, access governance, or continuous review.
- **Control 13: Network Monitoring and Defense.** Only a narrow host authentication-log use case is addressed; this is not network traffic monitoring or a full defense capability.
- **Control 17: Incident Response Management.** The runbook demonstrates a small part of analyst triage and documentation, not a complete organizational incident-response program.

## MITRE ATT&CK
- **T1110 – Brute Force:** behaviour reference for repeated authentication failures. The rule does not prove an attacker is present.
- A successful login after failures may warrant investigation but is not independently proof of account compromise.

## Indian regulatory awareness (not a compliance assessment)

### CERT-In Directions, 28 April 2022
The Directions issued under section 70B(6) of the Information Technology Act, 2000 include requirements for covered entities to report specified cyber incidents in Annexure I within six hours of noticing them or being brought to notice, and to enable ICT-system logs and maintain them securely for a rolling 180 days within Indian jurisdiction.

**Project relevance:** SentinelLite demonstrates a small part of log analysis and analyst triage. It does not implement the CERT-In reporting process, a 180-day retention system, jurisdiction controls, an organizational point of contact, or incident classification against the full Annexure I. A local portfolio lab is not itself evidence that these organizational duties apply to its operator.

### Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025
The DPDP Rules, 2025 were notified with phased commencement. Rules 3, 5–16, 22 and 23 are scheduled to commence 18 months after publication on 13 November 2025 (13 May 2027). Rule 6 includes security safeguards and specified log-retention requirements for relevant Data Fiduciaries processing personal data.

**Project relevance:** Avoid real personal data in the portfolio. SentinelLite does not implement DPDP security governance, breach notification, retention scheduling, data-principal rights, or processor contracts. Check the operative Gazette notifications and obtain qualified legal advice before relying on any compliance interpretation.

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
- CERT-In Directions (28 April 2022): https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf
- DPDP Rules, 2025 Gazette notification: https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf
- Digital Personal Data Protection Act, 2023: https://www.meity.gov.in/data-protection-framework
