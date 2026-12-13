import unittest
from src.sentinel import analyse_lines, parse_line

class SentinelLiteTests(unittest.TestCase):
    def test_parse_failed_ssh_login(self):
        line = "Dec 13 10:00:00 labhost sshd[100]: Failed password for invalid user admin from 203.0.113.10 port 5000 ssh2"
        event = parse_line(line, 1)
        self.assertEqual(event["event_type"], "ssh_failed_login")
        self.assertEqual(event["source_ip"], "203.0.113.10")

    def test_parse_successful_ssh_login(self):
        line = "Dec 13 10:01:00 labhost sshd[101]: Accepted publickey for analyst from 203.0.113.10 port 5001 ssh2"
        self.assertEqual(parse_line(line, 2)["event_type"], "ssh_successful_login")

    def test_parse_sudo_command(self):
        line = "Dec 13 10:04:00 labhost sudo: analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/systemctl status ssh"
        event = parse_line(line, 3)
        self.assertEqual(event["event_type"], "sudo_command")
        self.assertIn("systemctl", event["command"])

    def test_threshold_alert(self):
        lines = [f"Dec 13 10:0{i}:00 labhost sshd[10{i}]: Failed password for admin from 203.0.113.10 port 5000 ssh2" for i in range(5)]
        report = analyse_lines(lines, threshold=5)
        self.assertEqual(report["summary"]["alerts"], 1)
        self.assertEqual(report["alerts"][0]["rule_id"], "SL-SSH-001")
        self.assertEqual(report["alerts"][0]["severity"], "HIGH")

    def test_success_after_failures_alert(self):
        lines = [f"Dec 13 10:0{i}:00 labhost sshd[10{i}]: Failed password for admin from 203.0.113.20 port 5000 ssh2" for i in range(2)]
        lines.append("Dec 13 10:03:00 labhost sshd[103]: Accepted password for analyst from 203.0.113.20 port 5000 ssh2")
        report = analyse_lines(lines, threshold=5)
        self.assertTrue(any(a["rule_id"] == "SL-SSH-002" for a in report["alerts"]))

    def test_success_before_failures_is_not_correlated(self):
        lines = [
            "Dec 13 10:00:00 labhost sshd[100]: Accepted password for analyst from 203.0.113.20 port 5000 ssh2",
            "Dec 13 10:01:00 labhost sshd[101]: Failed password for admin from 203.0.113.20 port 5000 ssh2",
        ]
        report = analyse_lines(lines, threshold=5)
        self.assertFalse(any(a["rule_id"] == "SL-SSH-002" for a in report["alerts"]))

    def test_unrecognized_line_ignored(self):
        self.assertIsNone(parse_line("not a syslog record", 1))

    def test_threshold_must_be_at_least_two(self):
        with self.assertRaises(ValueError):
            analyse_lines([], threshold=1)

if __name__ == "__main__":
    unittest.main()
