# Test Plan

## Objective
Verify supported authentication records are parsed consistently, detection thresholds behave as expected, and invalid configuration is rejected.

## Automated test cases
| Test | Expected result |
|---|---|
| Parse failed SSH login | Event includes type and source IP |
| Parse successful SSH login | Successful event is normalized |
| Five failures from one IP | SL-SSH-001 High alert |
| Successful login from IP with failures | SL-SSH-002 Medium alert |
| Unrecognized line | Safely ignored |
| Threshold below two | ValueError / CLI argument rejection |

## Run
```bash
python3 -m unittest discover -s tests -v
```

## Manual demo
```bash
python3 src/sentinel.py --log-file samples/auth.log --threshold 5 --output reports/demo-report.json
python3 -m json.tool reports/demo-report.json | less
```

## Acceptance criteria
- Tests pass on supported Python version.
- Sample produces a high-severity repeated-authentication-failure alert.
- Successful login from the same sample IP is correlated.
- Source sample is unchanged.
- Report output is valid JSON.
- No network connections or privileged actions are performed.

## Evidence to retain
Capture terminal output for test and sample analysis. Use synthetic logs only in screenshots or public documentation.
