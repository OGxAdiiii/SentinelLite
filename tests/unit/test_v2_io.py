import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from sentinel.collectors.linux.auth_collector import collect_file
from sentinel.collectors.windows.eventlog_collector import collect_security_events
from sentinel.reporting.json_report import build_report,write_report
from sentinel.reporting.text_report import render_text
from sentinel.detection.engine import analyse_events
from sentinel.cli import _events_from_input

class IOTests(unittest.TestCase):
    def test_missing_file_is_reported(self):
        events,errors=collect_file("/this/path/does/not/exist")
        self.assertEqual(events,[])
        self.assertTrue(errors)

    def test_json_report_round_trip(self):
        report=build_report([],analyse_events([]))
        with tempfile.TemporaryDirectory() as folder:
            path=write_report(report,Path(folder)/"report.json")
            self.assertEqual(json.loads(path.read_text())["schema_version"],"2.0")

    def test_human_readable_report(self):
        report=build_report([],analyse_events([]))
        rendered=render_text(report)
        self.assertIn("SentinelLite",rendered)
        self.assertIn("ALERTS",rendered)

    def test_windows_fixture_input(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"events.json"
            path.write_text(json.dumps([{"Id":1102,"TimeCreated":"2026-12-14T10:00:00Z","MachineName":"WIN-LAB"}]))
            events=_events_from_input(path)
            self.assertEqual(events[0]["event_type"],"security_log_cleared")

    def test_permission_error_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"auth.log"
            path.write_text("fixture")
            with patch("pathlib.Path.open",side_effect=PermissionError):
                events,errors=collect_file(path)
            self.assertEqual(events,[])
            self.assertIn("Permission denied",errors[0])

    def test_invalid_json_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"broken.json";path.write_text("{broken")
            with self.assertRaises(json.JSONDecodeError):
                _events_from_input(path)

    def test_windows_collector_reports_missing_powershell(self):
        with patch("sentinel.collectors.windows.eventlog_collector.shutil.which",return_value=None):
            events,errors=collect_security_events()
        self.assertEqual(events,[])
        self.assertIn("PowerShell",errors[0])

    def test_windows_collector_builds_safe_get_winevent_query(self):
        payload=json.dumps({"Id":4720,"TimeCreated":"2026-12-14T10:00:00Z",
                            "MachineName":"WIN-LAB","RecordId":88,
                            "EventData":{"TargetUserName":"lab-user"}})
        completed=SimpleNamespace(returncode=0,stdout=payload,stderr="")
        with patch("sentinel.collectors.windows.eventlog_collector.shutil.which",
                   side_effect=lambda name:"/fake/pwsh" if name=="pwsh" else None):
            with patch("sentinel.collectors.windows.eventlog_collector.subprocess.run",return_value=completed) as run:
                events,errors=collect_security_events()
        self.assertFalse(errors)
        self.assertEqual(events[0]["username"],"lab-user")
        command=run.call_args.args[0][-1]
        self.assertIn("Get-WinEvent",command)
        self.assertIn("Security",command)

if __name__=="__main__":unittest.main()
