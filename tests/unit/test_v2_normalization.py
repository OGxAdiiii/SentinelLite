import unittest
from sentinel.core.normalizer import normalize_windows_event,parse_syslog_line

class NormalizationTests(unittest.TestCase):
    def test_linux_failed_login(self):
        event=parse_syslog_line("Dec 14 10:00:00 lab sshd[100]: Failed password for admin from 203.0.113.10 port 5000 ssh2",1,2026)
        self.assertEqual(event["event_type"],"ssh_failed_login")
        self.assertEqual(event["source_ip"],"203.0.113.10")
        self.assertEqual(event["operating_system"],"linux")

    def test_linux_success(self):
        event=parse_syslog_line("Dec 14 10:01:00 lab sshd[101]: Accepted publickey for analyst from 203.0.113.10 port 5001 ssh2",2,2026)
        self.assertEqual(event["event_type"],"ssh_successful_login")

    def test_pam_failure(self):
        event=parse_syslog_line("Dec 14 10:02:00 lab sshd[102]: pam_unix(sshd:auth): authentication failure; logname= uid=0 ruser= rhost=203.0.113.11",3,2026)
        self.assertEqual(event["event_type"],"pam_authentication_failure")

    def test_sudo(self):
        event=parse_syslog_line("Dec 14 10:04:00 lab sudo: analyst : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id",4,2026)
        self.assertEqual(event["event_type"],"sudo_command")
        self.assertEqual(event["metadata"]["command"],"/usr/bin/id")

    def test_windows_event_id_normalization(self):
        event=normalize_windows_event({"Id":4625,"TimeCreated":"2026-12-14T10:00:00+00:00",
          "MachineName":"WIN-LAB","RecordId":99,"Message":"Account Name: analyst\nSource Network Address: 198.51.100.8"})
        self.assertEqual(event["event_type"],"logon_failure")
        self.assertEqual(event["username"],"analyst")
        self.assertEqual(event["source_ip"],"198.51.100.8")
        self.assertEqual(event["event_id"],"4625")

    def test_windows_structured_event_data_has_priority(self):
        event=normalize_windows_event({"Id":4624,"MachineName":"WIN-LAB","RecordId":100,
          "Message":"Account Name: SYSTEM\\nSource Network Address: -",
          "EventData":{"TargetUserName":"interactive-user","IpAddress":"192.0.2.25"}})
        self.assertEqual(event["username"],"interactive-user")
        self.assertEqual(event["source_ip"],"192.0.2.25")

    def test_supported_windows_event_id_catalog(self):
        expected={
          4624:"logon_success",4634:"logoff",4648:"explicit_credentials_logon",
          4672:"special_privileges_assigned",4688:"process_creation",4697:"service_installed",
          4722:"user_enabled",4725:"user_disabled",4726:"user_deleted",
        }
        for event_id,event_type in expected.items():
            with self.subTest(event_id=event_id):
                self.assertEqual(normalize_windows_event({"Id":event_id})["event_type"],event_type)

    def test_windows_unknown_event_ignored(self):
        self.assertIsNone(normalize_windows_event({"Id":9999}))

    def test_malformed_linux_record_ignored(self):
        self.assertIsNone(parse_syslog_line("not a syslog record",1))

if __name__=="__main__": unittest.main()
