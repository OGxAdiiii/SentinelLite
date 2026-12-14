# Linux Setup

## Supported inputs
- `/var/log/auth.log` (common on Ubuntu/Linux Mint).
- `/var/log/secure` (common on some RPM-based distributions).
- Explicitly supplied syslog-style authentication log exports.

## Run
```bash
PYTHONPATH=src python3 -m sentinel status
PYTHONPATH=src python3 -m sentinel collect --once
PYTHONPATH=src python3 -m sentinel analyze --input samples/auth.log
PYTHONPATH=src python3 -m sentinel monitor --input /var/log/auth.log
```

## Permissions
A standard user may not be allowed to read authentication logs. Use an approved readable export or an authorized access path. Never chmod/chown system logs or weaken security controls to make collection work.

## Limitations
Current Linux parser targets common syslog SSH, PAM and sudo messages. Journald-native API ingestion, distro-specific variants and robust year/time-zone reconstruction need additional testing. Live monitor uses file offsets and inode/truncation checks; log rotation and restarts should still be validated on each target distribution.
