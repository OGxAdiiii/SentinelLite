# SentinelLite 2.0
### Cross-platform endpoint security log analysis

**Version:** 2.0.0 · **Status:** Development release · **Platforms:** Linux and Windows

SentinelLite is a read-only Python application for collecting or analyzing selected endpoint security events, normalizing them into a shared event schema, applying transparent detection rules, and producing local JSON reports for analyst review.

> Educational SOC/Blue Team portfolio project. It is not a production SIEM, EDR, antivirus, intrusion-prevention system, compliance certification, or proof that a host is secure.

## Features implemented
- Linux syslog-style SSH failed/successful login, PAM failure and sudo parsing.
- Linux sources: `/var/log/auth.log`, `/var/log/secure`, or an explicitly supplied file.
- Windows Security Event Log collection through PowerShell `Get-WinEvent`.
- Windows exported JSON analysis using Security Event IDs 4624, 4625, 4634, 4648, 4672, 4688, 4697, 4720, 4722, 4725, 4726, 4732 and 1102.
- Shared event schema and time-window-aware authentication correlation.
- Eight documented detection identifiers with JSON and human-readable report output.
- Offline analysis on Linux and Windows-exported event fixtures.
- Linux file monitor with offset checkpoint, truncation/rotation detection and graceful Ctrl+C.
- Standard-library runtime; pytest is an optional development dependency.

## Quick installation

SentinelLite requires **Python 3.11 or newer** and Git. Its runtime has no third-party Python dependencies. The commands below install the project into an isolated virtual environment; they do not install it system-wide.

### Linux (Linux Mint / Ubuntu)

```bash
# Install prerequisites (if they are not already installed)
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip

# Download the project and enter its directory
git clone https://github.com/OGxAdiiii/SentinelLite.git
cd SentinelLite

# Create and activate an isolated environment
python3 -m venv .venv
source .venv/bin/activate

# Install SentinelLite from the checked-out source
python -m pip install --upgrade pip
python -m pip install -e .

# Confirm that the command is available
sentinel --help
sentinel status
```

### Windows (PowerShell)

Install Git and Python 3.11+ first. During Python setup, enable the option to add Python to PATH. Then run:

```powershell
git clone https://github.com/OGxAdiiii/SentinelLite.git
Set-Location SentinelLite

# Create an isolated environment
py -3 -m venv .venv

# Install using the environment's Python (activation is not required)
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .

# Confirm that the command is available
.\.venv\Scripts\sentinel.exe --help
.\.venv\Scripts\sentinel.exe status
```

### Run a safe sample analysis

Start with the included synthetic fixtures. These examples do not read or change the user's real system logs.

Linux (from the repository root, with the virtual environment active):

```bash
sentinel rules list
sentinel analyze --input samples/auth.log --output /tmp/sentinel-linux.json
sentinel report --input /tmp/sentinel-linux.json
```

Windows (PowerShell, from the repository root):

```powershell
.\.venv\Scripts\sentinel.exe rules list
.\.venv\Scripts\sentinel.exe analyze --input samples/windows/security.json --output "$env:TEMP\sentinel-windows.json"
.\.venv\Scripts\sentinel.exe report --input "$env:TEMP\sentinel-windows.json"
```

To leave the Linux virtual environment, run `deactivate`. To update an existing clone later, run `git pull` from the repository directory and repeat `python -m pip install -e .` (Linux) or the equivalent `.venv` Python command (Windows).

## Quick start (run from source without installing)
From the repository root:
```bash
PYTHONPATH=src python3 -m sentinel status
PYTHONPATH=src python3 -m sentinel rules list
PYTHONPATH=src python3 -m sentinel analyze --input samples/auth.log --output /tmp/sentinel-linux.json
PYTHONPATH=src python3 -m sentinel analyze --input samples/windows/security.json --output /tmp/sentinel-windows.json
PYTHONPATH=src python3 -m sentinel report --input /tmp/sentinel-windows.json
```

Legacy 0.1 commands remain available:
```bash
python3 src/sentinel.py --log-file samples/auth.log --threshold 5 --output /tmp/sentinel-legacy.json
python3 -m unittest discover -s tests -v
```

## Collection and monitoring
One local collection pass:
```bash
PYTHONPATH=src python3 -m sentinel collect --once
```
Linux live monitoring:
```bash
PYTHONPATH=src python3 -m sentinel monitor --input /var/log/auth.log
```
Monitoring stores an offset checkpoint in `reports/.sentinel-checkpoint.json`. It does not yet implement a Windows live subscription or persist a rolling detection window across process restarts.

## Configuration
Edit `config/sentinel.toml`. Defaults: threshold 5, correlation window 10 minutes, monitor interval 5 seconds. No external runtime packages are required.

## Detection rules
See [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md). Alerts are leads requiring analyst validation. A rule match is not proof of compromise.

## Security
- Read-only collection; no firewall, account, service or audit-policy changes.
- No credentials or authentication secrets are collected intentionally.
- Log content is untrusted input and is never executed.
- Real logs and reports can contain personal or operational data. Keep them local and out of Git.
- Do not weaken permissions to bypass log access restrictions.

## Current limitations
- Windows live monitoring is not implemented; Windows collection is one-shot.
- Linux journald API collection is not implemented; analyze exported syslog text.
- Windows EventData fields are parsed from event XML where available; rendered-message fallback remains best-effort and locale-sensitive.
- Windows 4688 process visibility depends on audit policy and available event fields.
- No persistent database, dashboard, network transmission, automatic response or production hardening.
- Full release acceptance criteria are not yet met. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Synthetic sample reports
- `reports/demo-report.json`: Linux authentication sample analysis.
- `reports/windows-demo-report.json`: Windows Security Event fixture analysis.

Both reports use synthetic events and documentation-only IP ranges.

## Documentation
Architecture, installation, user guide, Windows/Linux setup, rules, testing, security model, troubleshooting, changelog and limitations are in `docs/`.

## Project ownership and AI assistance
Project owner and maintainer: **Adi**. AI assistance was used for development support. OpenAI is not a co-owner, sponsor, maintainer or endorser. See [docs/AI_ASSISTANCE.md](docs/AI_ASSISTANCE.md).
