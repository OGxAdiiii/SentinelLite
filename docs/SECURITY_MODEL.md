# Security Model

## Security goals
- Read-only collection and offline analysis.
- Least privilege and transparent permission failures.
- Data-only parsing of untrusted event content.
- Local report generation without network transmission.
- No secrets, password capture or automated containment.

## Trust boundaries
Log sources and exported JSON are untrusted. A malicious user may control portions of event messages. Parsers must never evaluate, import, shell-execute or otherwise interpret event strings as code.

## Data handling
Events can contain usernames, source addresses, hostnames, process paths and command-line fragments. Minimize retained data, restrict report access, redact before sharing and keep genuine exports out of Git.

## Privilege model
The application should run as a standard user whenever the operating system permits. Access denied is a valid safe outcome. SentinelLite does not request elevation, change log ACLs or alter Windows audit settings.

## Non-goals
No antivirus, EDR prevention, network firewall changes, account disabling, service modification, persistence, credential theft or regulatory compliance certification.
