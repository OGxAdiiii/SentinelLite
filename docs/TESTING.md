# Testing

## Run the suite
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
With the optional pytest dependency:
```bash
pytest -q
```

## Test strategy
- Unit tests use synthetic Linux syslog lines and synthetic Windows Event ID dictionaries.
- No real credentials or production logs are required.
- Windows APIs are not invoked by the unit tests.
- Integration checks exercise fixture ingestion and JSON report serialization.
- The original eight unittest regression tests are retained.

## Coverage areas
Linux SSH/PAM/sudo parsing; Windows 4625 normalization; account creation, privileged group membership and log clearing rules; time windows; event correlation; invalid thresholds; missing files; malformed records; Windows JSON input; JSON report output.

## Known gaps
Live monitor checkpoint recovery, log rotation edge cases, permission-denied integration tests, Windows PowerShell execution on a Windows host, all listed Windows Event ID variants, duplicate-event suppression and unsupported-platform CI still require dedicated integration coverage. A passing local suite does not establish production readiness.
