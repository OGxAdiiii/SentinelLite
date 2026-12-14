#!/usr/bin/env python3
"""SentinelLite: read-only Linux authentication-log triage utility."""
from __future__ import annotations
import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")
PAM_FAILURE_RE = re.compile(r"authentication failure;.*?rhost=(?P<ip>\S+)")
SUCCESS_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
SUDO_RE = re.compile(r"(?P<user>\S+)\s*:\s+.*?COMMAND=(?P<command>.+)")
SYSLOG_RE = re.compile(r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+[0-9:]{8})\s+(?P<host>\S+)\s+(?P<process>[^:\[]+)(?:\[\d+\])?:\s+(?P<message>.*)$")

def parse_line(line: str, line_number: int) -> dict | None:
    match = SYSLOG_RE.match(line.strip())
    if not match:
        return None
    message = match.group("message")
    common = {"timestamp": match.group("timestamp"), "host": match.group("host"), "line_number": line_number}
    failed = FAILED_RE.search(message)
    if failed:
        return {**common, "event_type": "ssh_failed_login", "username": failed.group("user"), "source_ip": failed.group("ip")}
    pam_failure = PAM_FAILURE_RE.search(message)
    if pam_failure and pam_failure.group("ip") not in ("", "unknown", "127.0.0.1", "::1"):
        return {**common, "event_type": "pam_authentication_failure", "username": None, "source_ip": pam_failure.group("ip")}
    success = SUCCESS_RE.search(message)
    if success:
        return {**common, "event_type": "ssh_successful_login", "username": success.group("user"), "source_ip": success.group("ip")}
    if match.group("process").strip() == "sudo":
        sudo = SUDO_RE.search(message)
        if sudo:
            return {**common, "event_type": "sudo_command", "username": sudo.group("user"), "command": sudo.group("command")[:300]}
    return None

def analyse_lines(lines: list[str], threshold: int = 5) -> dict:
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    events = []
    failed_by_ip: dict[str, list[dict]] = defaultdict(list)
    successful_by_ip: dict[str, list[dict]] = defaultdict(list)
    for number, line in enumerate(lines, start=1):
        event = parse_line(line, number)
        if event is None:
            continue
        events.append(event)
        if event["event_type"] in ("ssh_failed_login", "pam_authentication_failure"):
            failed_by_ip[event["source_ip"]].append(event)
        elif event["event_type"] == "ssh_successful_login":
            successful_by_ip[event["source_ip"]].append(event)
    alerts = []
    for ip, failures in sorted(failed_by_ip.items()):
        if len(failures) >= threshold:
            alerts.append({
                "rule_id": "SL-SSH-001", "severity": "HIGH",
                "title": "Repeated authentication failures from one source",
                "source_ip": ip, "observed_failures": len(failures), "threshold": threshold,
                "first_observed": failures[0]["timestamp"], "last_observed": failures[-1]["timestamp"],
                "mitre_attack": ["T1110"],
                "recommended_action": "Validate source and account context; review surrounding logs. Do not block automatically."
            })
        later_successes = [event for event in successful_by_ip.get(ip, [])
                           if event["line_number"] > failures[0]["line_number"]]
        if later_successes:
            alerts.append({
                "rule_id": "SL-SSH-002", "severity": "MEDIUM",
                "title": "Successful login observed after authentication failures",
                "source_ip": ip, "observed_failures": len(failures),
                "successful_logins": len(later_successes), "mitre_attack": ["T1110"],
                "recommended_action": "Check whether successful authentication was expected; correlate with account, device, and change records."
            })
    counts = Counter(event["event_type"] for event in events)
    return {
        "schema_version": "1.0", "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "SentinelLite",
        "summary": {"recognized_events": len(events), "event_counts": dict(sorted(counts.items())),
                    "alerts": len(alerts), "threshold": threshold},
        "alerts": alerts, "events": events,
        "limitations": [
            "Offline log triage, not continuous endpoint monitoring.",
            "A threshold match is an investigative lead, not proof of compromise.",
            "Events are counted across the supplied file; this version does not enforce a time window.",
            "Correlation uses file order; it does not independently validate timestamps or clock skew.",
            "Coverage depends on host logging configuration, retention, and file permissions."
        ]
    }

def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only Linux authentication-log analysis.")
    parser.add_argument("--log-file", type=Path, default=Path("/var/log/auth.log"))
    parser.add_argument("--threshold", type=int, default=5, help="failed authentication events per source IP (minimum 2)")
    parser.add_argument("--output", type=Path, help="JSON report destination (default: reports/sentinel-report.json)")
    args = parser.parse_args()
    if args.threshold < 2:
        parser.error("--threshold must be at least 2")
    if not args.log_file.is_file():
        print(f"ERROR: log file not found: {args.log_file}", file=sys.stderr)
        return 2
    try:
        with args.log_file.open("r", encoding="utf-8", errors="replace") as handle:
            report = analyse_lines(handle.readlines(), args.threshold)
    except PermissionError:
        print("ERROR: permission denied. Use an authorized readable log copy; do not weaken system log permissions.", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: unable to read log: {exc}", file=sys.stderr)
        return 2
    output = args.output or Path("reports/sentinel-report.json")
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: unable to write report: {exc}", file=sys.stderr)
        return 2
    summary = report["summary"]
    print("SentinelLite analysis complete")
    print(f"Recognized events : {summary['recognized_events']}")
    print(f"Alerts generated  : {summary['alerts']}")
    print(f"JSON report       : {output}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
