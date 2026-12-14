"""Read-only Windows Security Event Log collector via PowerShell Get-WinEvent."""
import json
import shutil
import subprocess
from ...core.normalizer import WINDOWS_EVENT_TYPES,normalize_windows_event

def collect_security_events(max_events=500):
    executable=shutil.which("powershell.exe") or shutil.which("pwsh")
    if not executable:
        return [],["Windows Event Log collection is available only on Windows with PowerShell."]
    ids=",".join(str(value) for value in sorted(WINDOWS_EVENT_TYPES))
    limit=max(1,min(int(max_events),5000))
    script=("$ErrorActionPreference='Stop'; "
      f"try {{ $events=Get-WinEvent -FilterHashtable @{{LogName='Security';Id=@({ids})}} -MaxEvents {limit} -ErrorAction Stop }} "
      "catch { if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') { $events=@() } else { throw } }; "
      "$events=@($events) | "
      "ForEach-Object { $xml=[xml]$_.ToXml(); $data=@{}; "
      "if ($xml.Event.EventData) { foreach ($field in $xml.Event.EventData.Data) { "
      "if ($field.Name) { $data[[string]$field.Name]=[string]$field.'#text' } } }; "
      "[pscustomobject]@{Id=$_.Id;TimeCreated=$_.TimeCreated.ToString('o');"
      "MachineName=$_.MachineName;RecordId=$_.RecordId;ProviderName=$_.ProviderName;"
      "Message=$_.Message;UserId=[string]$_.UserId;EventData=$data} }; "
      "ConvertTo-Json -InputObject @($events) -Depth 6 -Compress")
    try:
        result=subprocess.run([executable,"-NoProfile","-NonInteractive","-Command",script],
            capture_output=True,text=True,timeout=45,check=False)
    except subprocess.TimeoutExpired: return [],["Timed out querying the Windows Security Event Log."]
    except OSError as exc: return [],[f"Unable to start PowerShell: {exc}"]
    if result.returncode:
        lines=(result.stderr or result.stdout).strip().splitlines()
        detail=lines[-1] if lines else "Unknown Windows Event Log error."
        return [],[f"Unable to read Security Event Log: {detail}. Check Security log permissions and audit availability."]
    try:
        payload=json.loads(result.stdout.strip() or "[]")
        if isinstance(payload,dict): payload=[payload]
        return [event for item in payload if (event:=normalize_windows_event(item)) is not None],[]
    except (json.JSONDecodeError,TypeError):
        return [],["PowerShell returned malformed JSON while reading the Security Event Log."]
