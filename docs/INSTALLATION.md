# Installation

## Requirements
- Python 3.11 or newer (TOML configuration uses the standard-library tomllib module).
- Linux Mint/Ubuntu or Windows 10/11.
- PowerShell on Windows for local Event Log collection.
- No third-party runtime dependency.

## Recommended editable installation
Linux:
```bash
cd "/path/to/SentinelLite"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
sentinel status
```

Windows PowerShell:
```powershell
Set-Location "C:\path\to\SentinelLite"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
sentinel status
```

## Run directly from source
Linux:
```bash
PYTHONPATH=src python3 -m sentinel status
```
Windows:
```powershell
$env:PYTHONPATH = "src"
python -m sentinel status
```

## Optional development test dependency
```bash
python -m pip install -r requirements-dev.txt
pytest -q
```
Windows activation: `.venv\Scripts\Activate.ps1`.

## Configuration
Review `config/sentinel.toml`. Use a dedicated output directory with restrictive permissions for real reports. Do not place real log exports in the public repository.
