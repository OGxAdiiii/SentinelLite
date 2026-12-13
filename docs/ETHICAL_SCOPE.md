# Ethical Scope and Safe Use

## Authorized use only
Analyse only systems and log files you own or are explicitly authorized to review. Follow applicable law, institutional policy, employer policy, and contractual scope.

## Safe design commitments
- Read-only input processing.
- No credential collection or password guessing.
- No scanning, exploitation, persistence, or stealth features.
- No automated firewall or account changes.
- No transmission of logs or reports to external services.
- No execution of strings found in log records.

## Privacy
Authentication logs may contain personal data, usernames, IP addresses, device names, and operational details. Minimize collection, restrict access, apply retention rules, and redact sensitive values before sharing.

## Portfolio publication checklist
- Use only synthetic logs in the repository.
- Inspect every staged file before committing.
- Keep real reports, real logs, secrets, tokens, and personal data out of Git.
- Review dependencies and licences before adding them.
- Never claim certification, compliance, or production readiness without independent evidence.
