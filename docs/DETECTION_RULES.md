# SentinelLite 2.0 Detection Rules

All alerts are investigative leads, not proof of compromise. The engine evaluates normalized events; it does not take containment actions.

## Rule summary

| Rule | Detection | Severity | Primary source |
|---|---|---|---|
| SL-AUTH-001 | Repeated authentication failures in a time window | High | Linux SSH/PAM; Windows 4625 |
| SL-AUTH-002 | Successful authentication after repeated failures | Medium | Linux SSH; Windows 4624/4625 |
| SL-PRIV-001 | Privileged activity observed | Medium | Linux sudo; Windows 4672 |
| SL-USER-001 | Account creation | High | Windows 4720 |
| SL-USER-002 | Local security group membership addition | High | Windows 4732 |
| SL-PROC-001 | Selected suspicious process command indicator | High | Windows 4688 |
| SL-SERVICE-001 | Service installation | High | Windows 4697 |
| SL-LOG-001 | Security audit log cleared | High | Windows 1102 |

## SL-AUTH-001 — Repeated authentication failures
- **Objective:** Identify repeated failed authentication attempts from one source within a configured time window.
- **Data sources:** Linux SSH failed login and PAM failure records; Windows Security 4625.
- **Logic:** Group failed events by source IP and find a sliding window with at least the configured threshold (default 5) within the configured interval (default 10 minutes).
- **Required fields:** event_type, source_ip, timestamp. If timestamps are absent, the engine emits a clearly labelled file-wide fallback count.
- **Severity:** High.
- **False positives:** NAT/VPN egress, shared jump hosts, password managers, user error, authorized testing.
- **Investigation:** Check source ownership, target accounts, logon type, VPN/NAT context, surrounding events and approved testing windows.
- **Tests:** Linux and Windows failed-event normalization; threshold inside/outside time window.

## SL-AUTH-002 — Successful authentication after failures
- **Objective:** Highlight a successful login from a source that recently generated threshold-level failures.
- **Data sources:** Linux SSH success/failure; Windows Security 4624 and 4625.
- **Logic:** After SL-AUTH-001 correlates a source, look for a successful authentication from the same source within the configured interval after a failure.
- **Required fields:** event_type, source_ip and timestamp; username is useful context but may be unavailable.
- **Severity:** Medium.
- **False positives:** User correcting a password, shared egress IP, VPN concentrator, legitimate password rotation.
- **Investigation:** Validate the account, device, logon type, source and change records; confirm whether the successful session was expected.
- **Tests:** Successful event following repeated failures and events outside the correlation window.

## SL-PRIV-001 — Privileged activity observed
- **Objective:** Bring privileged command execution or special-privilege assignment to analyst attention.
- **Data sources:** Linux sudo records; Windows Security 4672.
- **Logic:** Emit an alert for each normalized sudo command or special-privilege assignment.
- **Required fields:** event_type; username and command/account context where available.
- **Severity:** Medium.
- **False positives:** Expected system administration, maintenance scripts and approved support activity.
- **Investigation:** Verify operator, command, host, ticket/change approval and surrounding process or authentication events.
- **Tests:** Linux sudo parsing and Windows 4672 detection.

## SL-USER-001 — User account created
- **Objective:** Identify account creation activity.
- **Data sources:** Windows Security 4720.
- **Logic:** Emit an alert for each normalized user_created event.
- **Required fields:** event_id or event_type; target account name and actor context when available.
- **Severity:** High.
- **False positives:** Approved employee onboarding, service-account provisioning and test-lab setup.
- **Investigation:** Verify requester, account purpose, group memberships, owner and change ticket.
- **Tests:** Windows 4720 normalization and detection.

## SL-USER-002 — Privileged group membership changed
- **Objective:** Identify additions to security-enabled local groups.
- **Data sources:** Windows Security 4732.
- **Logic:** Emit an alert for each normalized local_group_member_added event.
- **Required fields:** event_id or event_type; group/member/actor fields when available.
- **Severity:** High.
- **False positives:** Approved access grants and endpoint administration.
- **Investigation:** Confirm group sensitivity, member identity, actor identity, approval and whether the change was expected.
- **Tests:** Windows 4732 normalization and detection.

## SL-PROC-001 — Suspicious process indicator
- **Objective:** Flag selected command-line strings that warrant process investigation.
- **Data sources:** Windows Security 4688 when process-creation auditing is enabled and relevant command-line fields are present.
- **Logic:** Case-insensitive substring checks for a small set of indicators such as encoded PowerShell command flags, selected download helpers and script-evaluation patterns.
- **Required fields:** process_creation event and available process/command-line text.
- **Severity:** High.
- **False positives:** Legitimate administrative automation, software deployment and support scripts.
- **Investigation:** Review process path, parent process, user, command line, signature, endpoint timeline and approved administration activity.
- **Tests:** 4688 normalization and synthetic command-indicator match.
- **Limitation:** This is a narrow string heuristic, not malware detection or process-behavior analysis.

## SL-SERVICE-001 — Service installation
- **Objective:** Identify Windows service installation events.
- **Data sources:** Windows Security 4697.
- **Logic:** Emit an alert for each normalized service_installed event.
- **Required fields:** event_id or event_type; service name, account and actor context where available.
- **Severity:** High.
- **False positives:** Approved application installs, endpoint agents and scheduled maintenance.
- **Investigation:** Verify service name, binary path, publisher, start account, installer and change approval.
- **Tests:** Windows 4697 normalization and detection.

## SL-LOG-001 — Security log cleared
- **Objective:** Identify clearing of the Windows Security audit log.
- **Data sources:** Windows Security 1102.
- **Logic:** Emit an alert for each normalized security_log_cleared event.
- **Required fields:** event_id or event_type; timestamp and actor context when available.
- **Severity:** High.
- **False positives:** Authorized log maintenance, though the event should still be investigated.
- **Investigation:** Preserve remaining logs, establish who cleared the log, check approved maintenance and correlate with other endpoint telemetry.
- **Tests:** Windows 1102 normalization and detection.

## Tuning and limitations
Threshold and time window are configured in `config/sentinel.toml` or overridden for offline analysis:
```bash
sentinel analyze --input samples/auth.log --threshold 5 --window-minutes 10
```
Missing fields are not fabricated. Detection quality depends on event collection, audit policy, retention, timestamps, source identity and host configuration. No automatic block, disable, kill or remediation action is performed.
