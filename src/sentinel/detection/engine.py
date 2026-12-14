"""Time-window-aware detection over normalized events."""
from collections import defaultdict
from datetime import datetime,timedelta,timezone
from .rules.authentication import RULES
from ..core.dedup import deduplicate_events

SUSPICIOUS_MARKERS=(" -enc "," -encodedcommand","frombase64string","downloadstring(","invoke-expression"," iwr ","certutil -urlcache","bitsadmin /transfer")

def _time(value):
    if not value:return None
    try:
        parsed=datetime.fromisoformat(str(value).replace("Z","+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except ValueError:return None

def analyse_events(events,threshold=5,window_minutes=10):
    if threshold<2:raise ValueError("threshold must be at least 2")
    if window_minutes<1:raise ValueError("window_minutes must be at least 1")
    events=deduplicate_events(events)
    ordered=sorted(events,key=lambda e:_time(e.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc))
    failures=defaultdict(list)
    for event in ordered:
        if event.get("event_type") in {"ssh_failed_login","pam_authentication_failure","logon_failure"} and event.get("source_ip"):
            failures[str(event["source_ip"])].append(event)
    alerts=[]; correlated=set(); window=timedelta(minutes=window_minutes)
    for ip,records in failures.items():
        dated=[(event,_time(event.get("timestamp"))) for event in records]
        dated=[item for item in dated if item[1] is not None]
        if not dated:
            if len(records)>=threshold:
                alerts.append({"rule_id":"SL-AUTH-001","severity":"HIGH","title":"Repeated authentication failures from one source",
                    "source_ip":ip,"observed_failures":len(records),"threshold":threshold,"window_minutes":window_minutes,
                    "correlation_note":"Timestamps unavailable; count evaluated across supplied records."})
            continue
        left=0; best=None
        for right,(_,stamp) in enumerate(dated):
            while stamp-dated[left][1]>window:left+=1
            count=right-left+1
            if count>=threshold and (best is None or count>best[1]):best=(left,count)
        if best:
            correlated.add(ip); selected=dated[best[0]:best[0]+best[1]]
            alerts.append({"rule_id":"SL-AUTH-001","severity":"HIGH","title":"Repeated authentication failures from one source",
                "source_ip":ip,"observed_failures":best[1],"threshold":threshold,"window_minutes":window_minutes,
                "first_observed":selected[0][1].isoformat(),"last_observed":selected[-1][1].isoformat(),
                "recommended_action":"Validate source, account and network context; review adjacent events. Do not block automatically."})
    for ip in correlated:
        failure_times=[_time(e.get("timestamp")) for e in failures[ip]]
        failure_times=[stamp for stamp in failure_times if stamp]
        for success in ordered:
            if success.get("event_type") not in {"ssh_successful_login","logon_success"} or str(success.get("source_ip") or "")!=ip:continue
            stamp=_time(success.get("timestamp"))
            if stamp and any(t<=stamp<=t+window for t in failure_times):
                alerts.append({"rule_id":"SL-AUTH-002","severity":"MEDIUM",
                    "title":"Successful authentication observed within the correlation window after failures",
                    "source_ip":ip,"username":success.get("username"),"window_minutes":window_minutes,
                    "recommended_action":"Validate whether the login was expected and correlate with account, endpoint and change records."})
                break
    simple={
      "special_privileges_assigned":("SL-PRIV-001","Privileged activity observed","MEDIUM"),
      "sudo_command":("SL-PRIV-001","Privileged command observed","MEDIUM"),
      "user_created":("SL-USER-001","User account creation observed","HIGH"),
      "local_group_member_added":("SL-USER-002","Local security group membership addition observed","HIGH"),
      "service_installed":("SL-SERVICE-001","Service installation observed","HIGH"),
      "security_log_cleared":("SL-LOG-001","Security audit log cleared","HIGH")}
    for event in ordered:
        kind=event.get("event_type")
        if kind in simple:
            rule,title,severity=simple[kind]
            alerts.append({"rule_id":rule,"severity":severity,"title":title,
                "event_reference":event.get("raw_event_reference"),"username":event.get("username"),
                "timestamp":event.get("timestamp"),
                "recommended_action":"Validate the activity against approved administrative changes and investigate unexpected activity."})
        if kind=="process_creation":
            searchable=" ".join(str(event.get(k) or "") for k in ("process_name","metadata")).lower()
            if any(marker in searchable for marker in SUSPICIOUS_MARKERS):
                alerts.append({"rule_id":"SL-PROC-001","severity":"HIGH","title":"Suspicious process command indicator observed",
                    "event_reference":event.get("raw_event_reference"),"timestamp":event.get("timestamp"),
                    "recommended_action":"Review process lineage, command context and authorization."})
    return {"rule_count":len(RULES),"alerts":alerts,
      "summary":{"recognized_events":len(events),"alerts":len(alerts),"threshold":threshold,"window_minutes":window_minutes}}
