"""Human-readable report rendering."""
def render_text(report):
    summary=report.get("summary",{})
    lines=[
        f"{report.get('tool','SentinelLite')} {report.get('version','')}".strip(),
        f"Generated: {report.get('generated_at','unknown')}",
        f"Recognized events: {summary.get('recognized_events',0)}",
        f"Alerts: {summary.get('alerts',len(report.get('alerts',[])))}",
        f"Threshold: {summary.get('threshold','n/a')} | Window: {summary.get('window_minutes','n/a')} minutes",
        "",
        "ALERTS",
    ]
    alerts=report.get("alerts",[])
    if not alerts:lines.append("No detection rules matched.")
    for alert in alerts:
        lines.append(f"[{alert.get('severity','INFO')}] {alert.get('rule_id','UNKNOWN')} - {alert.get('title','Untitled')}")
        if alert.get("source_ip"):lines.append(f"  Source IP: {alert['source_ip']}")
        if alert.get("username"):lines.append(f"  Username: {alert['username']}")
        if alert.get("recommended_action"):lines.append(f"  Analyst action: {alert['recommended_action']}")
    errors=report.get("collector_errors",[])
    if errors:
        lines.extend(["","COLLECTOR ERRORS",*[f"- {item}" for item in errors]])
    limitations=report.get("limitations",[])
    if limitations:
        lines.extend(["","LIMITATIONS",*[f"- {item}" for item in limitations]])
    return "\n".join(lines)+"\n"
