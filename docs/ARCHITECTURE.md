# SentinelLite Architecture

## Purpose
An offline pipeline for parsing selected Linux authentication records, normalizing events, applying simple detection logic, and exporting findings for analyst review.

## Components
1. **Input:** authorized syslog-style authentication log.
2. **Parser:** extracts timestamp, host, event type, username, and source IP where available.
3. **Normalizer:** represents records as consistent Python dictionaries.
4. **Detection engine:** applies threshold and cross-event correlation rules.
5. **Reporter:** writes JSON summary, events, alerts, and limitations.
6. **Analyst:** validates findings and records a disposition.

## Data flow
```mermaid
flowchart LR
    A[Log file] --> B[Parser]
    B --> C[Normalized events]
    C --> D[Rule engine]
    D --> E[Alert objects]
    C --> F[Event context]
    E --> G[JSON serializer]
    F --> G
    G --> H[Analyst review]
```

## Trust boundaries
- The log file is untrusted input. It may be malformed or contain attacker-controlled strings.
- Parsing is data-only. Parsed fields are never passed to a shell or executed.
- The report directory is local output. Access should be limited to the owner.
- Git is for source history; generated reports are ignored to reduce accidental disclosure.

## Failure handling
- Missing input or insufficient permissions: exit with an error; do not weaken system permissions.
- Malformed/unrecognized records: ignore safely.
- Output failure: return non-zero exit status.
- Threshold below two: reject configuration.

## Design constraints
No network listener, daemon, privileged actions, firewall integration, automated account changes, or third-party dependencies are included.
