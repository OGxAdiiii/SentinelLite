import unittest
from sentinel.core.normalizer import normalize_windows_event
from sentinel.detection.engine import analyse_events

def event(kind,stamp,ip="203.0.113.1",username="analyst"):
    return {"event_type":kind,"timestamp":stamp,"source_ip":ip,"username":username,
            "operating_system":"linux","metadata":{},"raw_event_reference":"fixture"}

class DetectionTests(unittest.TestCase):
    def test_repeated_failures_inside_window(self):
        events=[event("ssh_failed_login",f"2026-12-14T10:0{i}:00+00:00") for i in range(5)]
        result=analyse_events(events,5,10)
        self.assertTrue(any(a["rule_id"]=="SL-AUTH-001" for a in result["alerts"]))

    def test_failures_outside_window_do_not_alert(self):
        events=[event("ssh_failed_login",f"2026-12-14T10:{i*3:02d}:00+00:00") for i in range(5)]
        result=analyse_events(events,5,5)
        self.assertFalse(any(a["rule_id"]=="SL-AUTH-001" for a in result["alerts"]))

    def test_success_after_failures_correlated(self):
        events=[event("logon_failure",f"2026-12-14T10:0{i}:00+00:00","198.51.100.5") for i in range(5)]
        events.append(event("logon_success","2026-12-14T10:06:00+00:00","198.51.100.5"))
        result=analyse_events(events,5,10)
        self.assertTrue(any(a["rule_id"]=="SL-AUTH-002" for a in result["alerts"]))

    def test_windows_user_creation_rule(self):
        normalized=normalize_windows_event({"Id":4720,"TimeCreated":"2026-12-14T10:00:00Z","MachineName":"WIN-LAB"})
        result=analyse_events([normalized])
        self.assertTrue(any(a["rule_id"]=="SL-USER-001" for a in result["alerts"]))

    def test_windows_privileged_group_rule(self):
        normalized=normalize_windows_event({"Id":4732,"TimeCreated":"2026-12-14T10:00:00Z","MachineName":"WIN-LAB"})
        result=analyse_events([normalized])
        self.assertTrue(any(a["rule_id"]=="SL-USER-002" for a in result["alerts"]))

    def test_windows_security_log_clear_rule(self):
        normalized=normalize_windows_event({"Id":1102,"TimeCreated":"2026-12-14T10:00:00Z","MachineName":"WIN-LAB"})
        result=analyse_events([normalized])
        self.assertTrue(any(a["rule_id"]=="SL-LOG-001" for a in result["alerts"]))

    def test_service_installation_rule(self):
        normalized=normalize_windows_event({"Id":4697,"TimeCreated":"2026-12-14T10:00:00Z","MachineName":"WIN-LAB"})
        result=analyse_events([normalized])
        self.assertTrue(any(a["rule_id"]=="SL-SERVICE-001" for a in result["alerts"]))

    def test_privileged_activity_rule(self):
        normalized=normalize_windows_event({"Id":4672,"TimeCreated":"2026-12-14T10:00:00Z","MachineName":"WIN-LAB"})
        result=analyse_events([normalized])
        self.assertTrue(any(a["rule_id"]=="SL-PRIV-001" for a in result["alerts"]))

    def test_suspicious_process_indicator(self):
        item=event("process_creation","2026-12-14T10:00:00+00:00")
        item["metadata"]={"message":"powershell.exe -EncodedCommand AAA"}
        result=analyse_events([item])
        self.assertTrue(any(a["rule_id"]=="SL-PROC-001" for a in result["alerts"]))

    def test_invalid_threshold_rejected(self):
        with self.assertRaises(ValueError):analyse_events([],1,10)

    def test_invalid_window_rejected(self):
        with self.assertRaises(ValueError):analyse_events([],5,0)

if __name__=="__main__":unittest.main()
