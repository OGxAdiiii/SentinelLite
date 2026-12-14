# Limitations and Release Readiness

SentinelLite 2.0 is an early development release. The following features are not complete or independently validated:

1. Windows live Event Log subscription and persistent record-ID checkpoint.
2. Linux journald-native collector.
3. Reliable event deduplication across rotated/replayed exports.
4. Persistent rolling correlation state across monitor restarts.
5. Additional event-ID-specific XML field mapping and edge-case validation beyond the currently extracted named EventData fields.
6. Integration testing on Windows 10 and Windows 11.
7. Automated log-rotation and collector-health integration tests; permission and checkpoint-recovery behavior have unit coverage.
8. CI matrix and reproducible release packaging.
9. Full coverage of every listed Windows event's field layout.
10. Production-grade process lineage or behavioral detection.

The Windows 4688 heuristic searches available event content for a few strings. It is not a malware detector. Windows Event Log availability depends on audit policy, retention, log access permissions and host configuration.

No claim of NIST, CIS, ISO, CERT-In, DPDP or other regulatory compliance or certification is made. The existing standards mapping is educational context only.

Do not deploy as an enterprise security control. Use synthetic events for demonstrations and validate every alert manually.
