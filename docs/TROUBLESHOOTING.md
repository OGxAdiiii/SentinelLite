# Troubleshooting

- **No module named sentinel:** run from repository root with `PYTHONPATH=src` (PowerShell: `$env:PYTHONPATH="src"`).
- **No auth log found:** check whether the distribution uses auth.log or secure; pass an authorized export with `analyze --input`.
- **Permission denied:** use an approved readable export or authorized account. Do not weaken system log permissions.
- **Windows PowerShell unavailable:** local Windows collection requires powershell.exe or pwsh.
- **Access denied to Security log:** verify approved Security log read permissions with the system administrator.
- **No Windows events:** relevant audit subcategories may be disabled or logs may have rolled over. SentinelLite does not enable auditing.
- **Invalid configuration:** threshold must be >= 2; window and monitor interval must be >= 1.
- **No alert:** verify timestamps, source IP extraction, selected event IDs and configured time window. Detection rules are deliberately narrow.
- **Monitor checkpoint:** default checkpoint is reports/.sentinel-checkpoint.json. Remove/reset it only when you intentionally want to replay the file.
