"""Read-only Linux authentication log collector."""
from pathlib import Path
from ...core.normalizer import parse_syslog_line

DEFAULT_SOURCES=(Path("/var/log/auth.log"),Path("/var/log/secure"))

def available_sources():
    return [path for path in DEFAULT_SOURCES if path.is_file()]

def collect_file(path):
    source=Path(path)
    if not source.is_file(): return [],[f"Log source not found: {source}"]
    events=[]; errors=[]
    try:
        with source.open("r",encoding="utf-8",errors="replace") as handle:
            for number,line in enumerate(handle,1):
                event=parse_syslog_line(line,number)
                if event:
                    event["metadata"]["source_file"]=str(source)
                    events.append(event)
    except PermissionError:
        errors.append(f"Permission denied reading {source}; do not weaken log permissions.")
    except OSError as exc:
        errors.append(f"Unable to read {source}: {exc}")
    return events,errors

def collect_available():
    sources=available_sources()
    if not sources: return [],["No supported Linux authentication log found (/var/log/auth.log or /var/log/secure)."]
    events=[]; errors=[]
    for source in sources:
        found,problems=collect_file(source); events.extend(found); errors.extend(problems)
    return events,errors
