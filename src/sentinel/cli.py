"""SentinelLite command-line interface."""
import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .config import load_config
from .core.normalizer import normalize_windows_event,parse_syslog_line
from .core.dedup import deduplicate_events
from .collectors.linux.auth_collector import available_sources,collect_available,collect_file
from .collectors.windows.eventlog_collector import collect_security_events
from .detection.engine import analyse_events
from .detection.rules.authentication import RULES
from .reporting.json_report import build_report,write_report
from .reporting.text_report import render_text
from .utils.platform_detection import platform_status,current_platform
from .utils.checkpoint import load_checkpoint,save_checkpoint


def _events_from_input(path):
    source=Path(path)
    if not source.is_file():raise FileNotFoundError(f"Input file not found: {source}")
    if source.suffix.lower() in {".json",".jsonl"}:
        content=source.read_text(encoding="utf-8")
        payload=[json.loads(line) for line in content.splitlines() if line.strip()] if source.suffix.lower()==".jsonl" else json.loads(content)
        if isinstance(payload,dict):payload=payload.get("events",[payload])
        if not isinstance(payload,list):raise ValueError("JSON input must contain an array of event objects.")
        events=[]
        for item in payload:
            if not isinstance(item,dict):continue
            if item.get("operating_system") and item.get("event_type"):events.append(item)
            else:
                event=normalize_windows_event(item)
                if event:events.append(event)
        return events
    events=[]
    with source.open("r",encoding="utf-8",errors="replace") as handle:
        for number,line in enumerate(handle,1):
            event=parse_syslog_line(line,number)
            if event:events.append(event)
    return events


def _analyze_and_write(events,config,output,errors=None):
    events=deduplicate_events(events)
    analysis=analyse_events(events,int(config["threshold"]),int(config["window_minutes"]))
    report=build_report(events,analysis,errors)
    path=write_report(report,output)
    print(f"SentinelLite {__version__} analysis complete")
    print(f"Recognized events : {analysis['summary']['recognized_events']}")
    print(f"Alerts generated  : {len(analysis['alerts'])}")
    print(f"JSON report       : {path}")
    if errors:
        for error in errors:print(f"COLLECTOR: {error}",file=sys.stderr)
    return 0


def _collect(config,output):
    os_name=current_platform()
    if os_name=="linux":
        configured_source=config.get("linux_log_path")
        events,errors=collect_file(configured_source) if configured_source else collect_available()
    elif os_name=="windows":events,errors=collect_security_events()
    else:events,errors=[],[f"Unsupported operating system: {platform_status()['operating_system']}"]
    result=_analyze_and_write(events,config,output,errors)
    return 2 if errors else result


def _monitor(config,source,checkpoint):
    if current_platform()!="linux":
        print("Live monitoring currently supports Linux authentication log files only; Windows Event Log live subscriptions are not implemented.",file=sys.stderr)
        return 2
    selected_source=source or config.get("linux_log_path") or (str(available_sources()[0]) if available_sources() else "/var/log/auth.log")
    path=Path(selected_source)
    state_path=Path(checkpoint)
    events=[]; previous_inode=None; offset=0
    state=load_checkpoint(state_path,path)
    if state:
        previous_inode=state["inode"];offset=state["offset"]
    elif state_path.exists():
        print("Ignoring invalid or mismatched checkpoint; starting at file beginning.",file=sys.stderr)
    print(f"Monitoring {path}. Press Ctrl+C to stop.")
    try:
        while True:
            try:
                stat=path.stat()
                if previous_inode!=stat.st_ino or stat.st_size<offset:
                    offset=0;previous_inode=stat.st_ino
                    print("Log rotation or truncation detected; checkpoint reset.")
                with path.open("rb") as handle:
                    handle.seek(offset)
                    lines=[raw.decode("utf-8",errors="replace") for raw in handle.readlines()]
                    new_offset=handle.tell()
                batch=[]
                for line in lines:
                    event=parse_syslog_line(line,0)
                    if event:batch.append(event)
                events.extend(batch)
                if batch:
                    result=analyse_events(events,int(config["threshold"]),int(config["window_minutes"]))
                    for alert in result["alerts"]:print(f"[{alert['severity']}] {alert['rule_id']} {alert['title']}")
                    events=events[-2000:]
                offset=new_offset
                save_checkpoint(state_path,path,previous_inode,offset)
            except FileNotFoundError:print(f"Log source unavailable: {path}",file=sys.stderr)
            except PermissionError:print(f"Permission denied reading {path}; do not weaken log permissions.",file=sys.stderr);return 2
            except OSError as exc:print(f"Monitor error: {exc}",file=sys.stderr)
            time.sleep(int(config["monitor_interval_seconds"]))
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
        return 0


def build_parser():
    parser=argparse.ArgumentParser(prog="sentinel",description="Read-only cross-platform endpoint security log analysis.")
    parser.add_argument("--config",help="TOML configuration path")
    commands=parser.add_subparsers(dest="command",required=True)
    commands.add_parser("status",help="Show platform and collector availability")
    collect=commands.add_parser("collect",help="Collect supported local security events")
    collect.add_argument("--once",action="store_true",help="Perform one collection pass")
    analyze=commands.add_parser("analyze",help="Analyze an exported Linux or Windows event file")
    analyze.add_argument("--input",required=True)
    analyze.add_argument("--output")
    analyze.add_argument("--threshold",type=int)
    analyze.add_argument("--window-minutes",type=int)
    monitor=commands.add_parser("monitor",help="Monitor a Linux authentication log using a persistent offset checkpoint")
    monitor.add_argument("--input")
    monitor.add_argument("--checkpoint",default="reports/.sentinel-checkpoint.json")
    rules=commands.add_parser("rules",help="List built-in detection rules")
    rules.add_argument("action",choices=["list"],default="list",nargs="?")
    report=commands.add_parser("report",help="Display an existing report as JSON or readable text")
    report.add_argument("--format",choices=["json","text"],default="json")
    report.add_argument("--input",default="reports/sentinel-report.json")
    commands.add_parser("test",help="Run the unittest suite")
    return parser


def main(argv=None):
    parser=build_parser();args=parser.parse_args(argv)
    try:config=load_config(args.config)
    except ValueError as exc:parser.error(str(exc))
    output=getattr(args,"output",None) or config["report_path"]
    if args.command=="status":
        status=platform_status()
        print(json.dumps(status,indent=2))
        if status["operating_system"]=="linux":
            print("Available auth logs:",", ".join(map(str,available_sources())) or "none detected")
        elif status["operating_system"]=="windows":print("Collector: PowerShell Get-WinEvent")
        else:print("Collector: unsupported")
        return 0
    if args.command=="rules":
        for rule in RULES:print(f"{rule['rule_id']} [{rule['severity']}] {rule['name']} | Sources: {', '.join(rule['data_sources'])}")
        return 0
    if args.command=="analyze":
        if args.threshold is not None:config["threshold"]=args.threshold
        if args.window_minutes is not None:config["window_minutes"]=args.window_minutes
        if int(config["threshold"])<2:parser.error("--threshold must be at least 2")
        if int(config["window_minutes"])<1:parser.error("--window-minutes must be at least 1")
        try:events=_events_from_input(args.input)
        except (OSError,ValueError,json.JSONDecodeError) as exc:print(f"ERROR: {exc}",file=sys.stderr);return 2
        return _analyze_and_write(events,config,output)
    if args.command=="collect":
        if not args.once:parser.error("collect currently requires --once")
        return _collect(config,output)
    if args.command=="monitor":return _monitor(config,args.input,args.checkpoint)
    if args.command=="report":
        path=Path(args.input)
        if not path.is_file():print(f"Report not found: {path}",file=sys.stderr);return 2
        try:payload=json.loads(path.read_text(encoding="utf-8"))
        except (OSError,json.JSONDecodeError) as exc:print(f"Invalid report: {exc}",file=sys.stderr);return 2
        print(render_text(payload) if args.format=="text" else json.dumps(payload,indent=2))
        return 0
    if args.command=="test":
        import unittest
        suite=unittest.defaultTestLoader.discover("tests")
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    return 2
