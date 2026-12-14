"""Deterministic duplicate-event suppression."""
import json

def deduplicate_events(events):
    seen=set(); unique=[]
    for event in events:
        raw_ref=event.get("raw_event_reference")
        if raw_ref:
            key=(event.get("operating_system"),event.get("hostname"),event.get("event_id"),
                 raw_ref,event.get("timestamp"),event.get("event_type"))
        else:
            key=json.dumps(event,sort_keys=True,default=str,separators=(",",":"))
        if key in seen:continue
        seen.add(key);unique.append(event)
    return unique
