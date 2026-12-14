import json
import tempfile
import unittest
from pathlib import Path
from sentinel.cli import main

ROOT=Path(__file__).resolve().parents[2]

class CLIIntegrationTests(unittest.TestCase):
    def test_linux_sample_to_json_report(self):
        with tempfile.TemporaryDirectory() as folder:
            output=Path(folder)/"linux.json"
            result=main(["analyze","--input",str(ROOT/"samples/auth.log"),"--output",str(output)])
            self.assertEqual(result,0)
            report=json.loads(output.read_text())
            self.assertEqual(report["summary"]["recognized_events"],8)
            self.assertTrue(report["alerts"])

    def test_windows_fixture_to_json_report(self):
        with tempfile.TemporaryDirectory() as folder:
            output=Path(folder)/"windows.json"
            result=main(["analyze","--input",str(ROOT/"samples/windows/security.json"),"--output",str(output)])
            self.assertEqual(result,0)
            report=json.loads(output.read_text())
            rule_ids={item["rule_id"] for item in report["alerts"]}
            self.assertIn("SL-USER-001",rule_ids)
            self.assertIn("SL-USER-002",rule_ids)
            self.assertIn("SL-LOG-001",rule_ids)

    def test_collect_once_uses_configured_synthetic_source(self):
        with tempfile.TemporaryDirectory() as folder:
            config=Path(folder)/"sentinel.toml"
            output=Path(folder)/"collected.json"
            source=ROOT/"samples/auth.log"
            config.write_text("\n".join([
                f'linux_log_path = "{source}"',
                f'report_path = "{output}"',
                "threshold = 5",
                "window_minutes = 10",
            ])+"\n")
            result=main(["--config",str(config),"collect","--once"])
            self.assertEqual(result,0)
            report=json.loads(output.read_text())
            self.assertEqual(report["summary"]["recognized_events"],8)

if __name__=="__main__":unittest.main()
