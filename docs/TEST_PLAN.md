# Test Plan

## Objective
Verify platform normalization, detection logic, safe failure handling, offline analysis and report output using synthetic fixtures.

## Automated cases
- Legacy Linux regression tests.
- SSH failed/successful login, PAM failure and sudo parsing.
- Windows Event ID 4625 normalization.
- Repeated failures inside and outside the configured time window.
- Successful login after repeated failures.
- Windows account creation, privileged group membership and Security log clearing.
- Selected suspicious process indicator.
- Invalid threshold and correlation window.
- Missing input file and JSON report round trip.
- Linux and Windows fixture-to-report integration.

## Run
```bash
PYTHONPATH=src python -m unittest discover -s tests -v
pytest -q
```

## Manual checks still required
- Real Windows 10/11 PowerShell Event Log collection.
- Security log access denied behavior on Windows.
- Linux permission-denied and rotated log integration.
- Live-monitor checkpoint restart and rotation behavior.
- Windows event localization and XML field extraction.

All automated tests use synthetic records. Do not use production logs or real credentials in tests.
