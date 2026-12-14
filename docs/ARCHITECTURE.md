# SentinelLite 2.0 Architecture

## Components
1. Platform detection and TOML configuration.
2. Linux auth-file collector and Windows PowerShell Event Log collector.
3. Platform parsers and common event schema.
4. Shared time-window-aware detection engine.
5. JSON report serializer and CLI.
6. Optional Linux file monitor with offset checkpoint.

## Data flow
```mermaid
flowchart TD
 A[Linux auth log] --> B[Linux collector/parser]
 W[Windows Security Event Log] --> X[PowerShell Get-WinEvent collector]
 J[Exported JSON or syslog] --> P[Offline input adapter]
 B --> N[Common normalized event schema]
 X --> N
 P --> N
 N --> D[Detection and time-window correlation]
 D --> R[JSON report]
 R --> H[Human analyst validation]
```

## Event contract
Every normalized event carries schema_version, event_id, timestamp, hostname, operating_system, event_category, event_type, username, source_ip, process_name, raw_event_reference, severity and metadata. Unavailable fields remain null. Platform-specific values belong in metadata.

## Trust boundaries
- Input logs are untrusted and may be malformed or attacker-controlled.
- Parsers treat content as data only; no event string is executed.
- The collector does not modify audit policies, permissions or endpoint configuration.
- Reports may contain sensitive operational details and should be access-restricted.

## Current operating modes
- Offline: analyze Linux syslog text or Windows exported JSON.
- One-shot: read supported local auth sources or Windows Security Event Log.
- Live: Linux file polling with a byte-offset checkpoint and basic inode/truncation handling. Windows live subscriptions are not yet implemented.

## Design constraints
No agent service, network listener, automatic blocking, account changes, persistence mechanism, external threat-intelligence lookup or telemetry upload.
