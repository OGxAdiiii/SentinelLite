"""Normalization helpers for supported Linux and Windows records."""
import re
from datetime import datetime
from .event_schema import make_event

SYSLOG_RE = re.compile(r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+[0-9:]{8})\s+(?P<host>\S+)\s+(?P<process>[^:\[]+)(?:\[\d+\])?:\s+(?P<message>.*)$")
FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
PAM_RE = re.compile(r"authentication failure;.*?rhost=(?P<ip>\S+)")
SUCCESS_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)")
SUDO_RE = re.compile(r"(?P<user>\S+)\s*:\s+.*?COMMAND=(?P<command>.+)")
WINDOWS_EVENT_TYPES = {
  4624:("authentication","logon_success","INFO"),4625:("authentication","logon_failure","MEDIUM"),
  4634:("authentication","logoff","INFO"),4648:("authentication","explicit_credentials_logon","MEDIUM"),
  4672:("privilege","special_privileges_assigned","MEDIUM"),4688:("process","process_creation","INFO"),
  4697:("service","service_installed","HIGH"),4720:("account","user_created","HIGH"),
  4722:("account","user_enabled","MEDIUM"),4725:("account","user_disabled","INFO"),
  4726:("account","user_deleted","MEDIUM"),4732:("privilege","local_group_member_added","HIGH"),
  1102:("audit","security_log_cleared","HIGH"),
}

def parse_syslog_line(line, line_number, year=None):
    match=SYSLOG_RE.match(line.strip())
    if not match: return None
    timestamp=match.group("timestamp")
    try:
        parsed=datetime.strptime(f"{year or datetime.now().year} {timestamp}","%Y %b %d %H:%M:%S")
        timestamp=parsed.astimezone().isoformat()
    except ValueError: pass
    message=match.group("message"); process=match.group("process").strip()
    failed=FAILED_RE.search(message); pam=PAM_RE.search(message); success=SUCCESS_RE.search(message)
    sudo=SUDO_RE.search(message) if process=="sudo" else None
    username=source_ip=command=None
    if failed: event_type,username,source_ip="ssh_failed_login",failed.group("user"),failed.group("ip")
    elif pam and pam.group("ip") not in ("","unknown","127.0.0.1","::1"):
        event_type,source_ip="pam_authentication_failure",pam.group("ip")
    elif success: event_type,username,source_ip="ssh_successful_login",success.group("user"),success.group("ip")
    elif sudo: event_type,username,command="sudo_command",sudo.group("user"),sudo.group("command")[:300]
    else: return None
    metadata={"source":"syslog","line_number":line_number}
    if command: metadata["command"]=command
    category="privilege" if event_type=="sudo_command" else "authentication"
    return make_event(event_id=None,timestamp=timestamp,hostname=match.group("host"),operating_system="linux",
        event_category=category,event_type=event_type,username=username,source_ip=source_ip,
        process_name=process,raw_event_reference=f"line:{line_number}",
        severity="MEDIUM" if "failed" in event_type else "INFO",metadata=metadata)

def _message_field(message,label):
    found=re.search(rf"(?im)^\s*{re.escape(label)}:\s*(.+?)\s*$",message)
    if not found: return None
    value=found.group(1).strip()
    return value if value and value.lower() not in {"-","n/a","none"} else None

def _event_data_value(data, *names):
    normalized={str(key).lower():value for key,value in data.items()}
    for name in names:
        value=normalized.get(name.lower())
        if value not in (None,"","-","N/A"):
            return value
    return None


def normalize_windows_event(record):
    try: event_id=int(record.get("Id",record.get("EventID",record.get("event_id"))))
    except (TypeError,ValueError): return None
    mapping=WINDOWS_EVENT_TYPES.get(event_id)
    if not mapping: return None
    category,event_type,severity=mapping
    message=str(record.get("Message") or record.get("message") or "")
    data=record.get("EventData") or record.get("event_data") or {}
    if not isinstance(data,dict): data={}
    timestamp=record.get("TimeCreated") or record.get("timestamp")
    if isinstance(timestamp,datetime): timestamp=timestamp.astimezone().isoformat()
    elif timestamp is not None: timestamp=str(timestamp)
    username=(record.get("TargetUserName") or record.get("SubjectUserName") or record.get("username")
        or _event_data_value(data,"TargetUserName","NewAccountName","AccountName","SubjectUserName","MemberName")
        or _message_field(message,"New Account Name") or _message_field(message,"Target Account Name")
        or _message_field(message,"Account Name"))
    source_ip=(record.get("IpAddress") or record.get("SourceNetworkAddress") or record.get("source_ip")
        or _event_data_value(data,"IpAddress","SourceNetworkAddress","ClientAddress")
        or _message_field(message,"Source Network Address"))
    process=(record.get("ProcessName") or record.get("process_name")
        or _event_data_value(data,"NewProcessName","ProcessName","Image")
        or _message_field(message,"Process Name"))
    metadata={k:v for k,v in {"provider":record.get("ProviderName"),
        "record_id":record.get("RecordId",record.get("record_id")),"message":message[:4000] if message else None,
        "user_id":record.get("UserId"),
        "event_data":data or None,
        "command_line":_event_data_value(data,"CommandLine","ProcessCommandLine"),
        "service_name":_event_data_value(data,"ServiceName")}.items() if v is not None}
    return make_event(event_id=event_id,timestamp=timestamp,hostname=record.get("MachineName") or record.get("hostname"),
        operating_system="windows",event_category=category,event_type=event_type,
        username=str(username) if username else None,source_ip=str(source_ip) if source_ip else None,
        process_name=str(process) if process else None,
        raw_event_reference=f"windows-security:{record.get('RecordId',record.get('record_id','unknown'))}",
        severity=severity,metadata=metadata)
