"""Canonical, platform-neutral event schema."""
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "2.0"

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def make_event(*, event_id, timestamp, hostname, operating_system, event_category,
               event_type, username=None, source_ip=None, process_name=None,
               raw_event_reference=None, severity="INFO", metadata=None):
    """Create a normalized event without inventing unavailable values."""
    return {
        "schema_version": SCHEMA_VERSION, "event_id": None if event_id is None else str(event_id),
        "timestamp": timestamp, "hostname": hostname, "operating_system": operating_system,
        "event_category": event_category, "event_type": event_type, "username": username,
        "source_ip": source_ip, "process_name": process_name,
        "raw_event_reference": raw_event_reference, "severity": severity, "metadata": metadata or {},
    }
