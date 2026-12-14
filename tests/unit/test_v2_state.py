import tempfile
import unittest
from pathlib import Path
from sentinel.core.dedup import deduplicate_events
from sentinel.utils.checkpoint import load_checkpoint,save_checkpoint

class StateTests(unittest.TestCase):
    def test_duplicate_event_is_removed(self):
        item={"operating_system":"windows","hostname":"WIN","event_id":"4625",
              "raw_event_reference":"windows-security:10","timestamp":"2026-12-14T10:00:00Z","event_type":"logon_failure"}
        self.assertEqual(len(deduplicate_events([item,item.copy()])),1)

    def test_distinct_record_ids_are_kept(self):
        first={"operating_system":"windows","hostname":"WIN","event_id":"4625","raw_event_reference":"windows-security:10"}
        second={**first,"raw_event_reference":"windows-security:11"}
        self.assertEqual(len(deduplicate_events([first,second])),2)

    def test_checkpoint_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"checkpoint.json"
            save_checkpoint(path,"/var/log/auth.log",1234,987)
            self.assertEqual(load_checkpoint(path,"/var/log/auth.log")["offset"],987)

    def test_checkpoint_rejects_wrong_source(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"checkpoint.json"
            save_checkpoint(path,"/var/log/auth.log",1234,987)
            self.assertIsNone(load_checkpoint(path,"/var/log/secure"))

    def test_corrupt_checkpoint_is_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"checkpoint.json";path.write_text("{bad json")
            self.assertIsNone(load_checkpoint(path,"/var/log/auth.log"))

if __name__=="__main__":unittest.main()
