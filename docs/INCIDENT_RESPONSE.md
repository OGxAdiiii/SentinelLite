# Analyst Triage and Incident Response Procedure

This is a training runbook, not a substitute for an organization's approved incident-response plan.

## 1. Validate the alert
- Confirm input file, host, time zone, and collection period.
- Check whether the source IP is expected (VPN, NAT, jump host, monitoring system, or test lab).
- Confirm records are complete and not duplicated.

## 2. Scope the activity
- Review surrounding authentication events for the source IP.
- Identify affected accounts and whether successful authentication occurred.
- Correlate with approved identity, endpoint, VPN, and change-management records.
- Establish whether activity is authorized testing or expected administration.

## 3. Preserve evidence
- Retain the original authorized log export unchanged.
- Record collection time, source host, collector, and file hash where policy permits.
- Restrict report access because usernames and IP addresses may be sensitive.
- Never upload real authentication logs to public repositories or public analysis services.

## 4. Escalate and contain
- Follow the organization's escalation matrix and obtain authorization before containment.
- Do not block addresses, disable accounts, or terminate sessions solely because this prototype raised an alert.
- If compromise is reasonably suspected, notify the designated security/IT contact promptly.

## 5. Document the case
Record case ID, analyst, detection rule, host, timestamps/time zone, source IP, affected account, evidence references, validation, impact assessment, approved actions, disposition, and lessons learned.

## 6. Close and improve
Classify as true positive, false positive, benign positive, or inconclusive according to team policy. Record gaps and propose a tested rule improvement.
