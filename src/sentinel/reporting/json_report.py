"""JSON report generation."""
import json
from datetime import datetime,timezone
from pathlib import Path
from .. import __version__

def build_report(events,analysis,errors=None):
    return {"schema_version":"2.0","generated_at":datetime.now(timezone.utc).isoformat(),
      "tool":"SentinelLite","version":__version__,"summary":analysis["summary"],
      "alerts":analysis["alerts"],"events":events,"collector_errors":errors or [],
      "limitations":["Alerts are investigative leads, not proof of compromise.",
        "Coverage depends on source audit configuration, retention, permissions and event completeness.",
        "Windows process indicators require process-creation auditing and command-line inclusion.",
        "This release performs no automated containment or remediation."]}

def write_report(report,output):
    path=Path(output); path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    return path
