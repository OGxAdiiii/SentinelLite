# User Guide

## Commands
| Command | Purpose |
|---|---|
| `sentinel status` | Platform and collector status |
| `sentinel rules list` | Built-in detection rule inventory |
| `sentinel analyze --input FILE` | Offline Linux text or Windows JSON analysis |
| `sentinel collect --once` | One local collection pass |
| `sentinel monitor --input FILE` | Linux file monitoring |
| `sentinel report --format json --input FILE` | Display an existing JSON report |
| `sentinel report --format text --input FILE` | Display a readable analyst summary |
| `sentinel test` | Run unittest suite |

Use `PYTHONPATH=src python -m sentinel ...` when running from the source repository.

## Examples
```bash
PYTHONPATH=src python -m sentinel analyze --input samples/auth.log --threshold 5 --window-minutes 10 --output /tmp/linux-report.json
PYTHONPATH=src python -m sentinel analyze --input samples/windows/security.json --output /tmp/windows-report.json
PYTHONPATH=src python -m sentinel rules list
```

## Exit behavior
- 0: command completed.
- 1: test suite failed.
- 2: invalid input, unsupported operation or collector error.

## Analyst workflow
Validate the source host, time zone, collection completeness and account context. Check VPN/NAT and authorized testing before escalating. Preserve the source export unchanged. Never take containment action solely because a prototype rule fired.
