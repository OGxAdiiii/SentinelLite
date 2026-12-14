# Windows Setup

## Supported collection
SentinelLite uses PowerShell `Get-WinEvent` to query the local `Security` event log. It does not install a Windows service or change audit policy.

## Run
Open PowerShell in the repository:
```powershell
$env:PYTHONPATH = "src"
python -m sentinel status
python -m sentinel collect --once
python -m sentinel analyze --input samples/windows/security.json --output .\reports\windows-demo.json
```

## Permissions
Security log access may be restricted. Use an account explicitly authorized to read the Security log. If access is denied, SentinelLite reports the collector error. Do not weaken the log ACL or grant broad privileges just to make the tool run.

## Audit prerequisites
Event generation depends on Windows Advanced Audit Policy and endpoint configuration. Process creation (4688) requires process-creation auditing; command-line inclusion requires the corresponding policy. Account-management, logon and other events likewise depend on audit settings. SentinelLite does not enable these policies.

## Event IDs
4624 successful logon; 4625 failed logon; 4634 logoff; 4648 explicit credentials; 4672 special privileges; 4688 process creation; 4697 service installation; 4720 account created; 4722 account enabled; 4725 account disabled; 4726 account deleted; 4732 local security group member added; 1102 Security audit log cleared.

Named EventData fields are extracted from each event's XML where available. Rendered-message fallback is best-effort and can vary by Windows language/version. Additional event-ID-specific field validation and Windows live subscriptions remain future work.
