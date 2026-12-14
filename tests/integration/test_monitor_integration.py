import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from sentinel.cli import _monitor
from sentinel.utils.checkpoint import load_checkpoint

class MonitorIntegrationTests(unittest.TestCase):
    def test_monitor_saves_and_resumes_file_offset(self):
        with tempfile.TemporaryDirectory() as folder:
            log=Path(folder)/"auth.log"
            checkpoint=Path(folder)/"state.json"
            log.write_text(
                "Dec 14 10:00:00 lab sshd[1]: Failed password for admin from 203.0.113.5 port 5000 ssh2\n"
                "Dec 14 10:01:00 lab sshd[2]: Failed password for admin from 203.0.113.5 port 5001 ssh2\n"
            )
            config={"linux_log_path":str(log),"threshold":2,"window_minutes":10,"monitor_interval_seconds":1}
            with patch("sentinel.cli.current_platform",return_value="linux"), patch("sentinel.cli.time.sleep",side_effect=KeyboardInterrupt):
                with redirect_stdout(io.StringIO()) as first_output:
                    self.assertEqual(_monitor(config,str(log),str(checkpoint)),0)
            first_state=load_checkpoint(checkpoint,log)
            self.assertEqual(first_state["offset"],log.stat().st_size)
            self.assertIn("SL-AUTH-001",first_output.getvalue())
            with log.open("a") as handle:
                handle.write("Dec 14 10:02:00 lab sshd[3]: Failed password for admin from 203.0.113.5 port 5002 ssh2\n")
            with patch("sentinel.cli.current_platform",return_value="linux"), patch("sentinel.cli.time.sleep",side_effect=KeyboardInterrupt):
                with redirect_stdout(io.StringIO()) as second_output:
                    self.assertEqual(_monitor(config,str(log),str(checkpoint)),0)
            second_state=load_checkpoint(checkpoint,log)
            self.assertGreater(second_state["offset"],first_state["offset"])
            self.assertNotIn("SL-AUTH-001",second_output.getvalue())

if __name__=="__main__":unittest.main()
