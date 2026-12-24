import json
import tempfile
import unittest
from pathlib import Path

from src.main import Sentinel


class SentinelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "config").mkdir()
        (self.root / "logs").mkdir()
        self.config = self.root / "config" / "inputs.yaml"
        self.log = self.root / "logs" / "test.log"
        self.config.write_text(
            "applications:\n  - name: test-app\n    path: ../logs/test.log\n",
            encoding="utf-8",
        )
        self.sentinel = Sentinel(self.config)

    def tearDown(self):
        self.temp.cleanup()

    def test_relative_paths_resolve_from_config(self):
        self.assertEqual(self.sentinel.make_paths_list(), [self.log.resolve()])

    def test_json_log_is_normalised(self):
        event = self.sentinel.parse_log_line(
            json.dumps({"timestamp": "2026-01-01T00:00:00Z", "level": "error", "message": "disk full"}),
            self.log, "test-app",
        )
        self.assertEqual(event["severity"], "error")
        self.assertEqual(event["message"], "disk full")

    def test_plain_text_is_preserved(self):
        event = self.sentinel.parse_log_line("service started", self.log, "test-app")
        self.assertEqual(event["message"], "service started")

    def test_auth_failure_detection(self):
        events = [{"message": "Failed password for root", "source": str(self.log), "timestamp": "now"}]
        alerts = self.sentinel.detect(events)
        self.assertEqual(alerts[0]["rule"], "multiple_auth_failures")

    def test_read_and_report(self):
        self.log.write_text('{"level":"warning","message":"authentication failure"}\n', encoding="utf-8")
        events = self.sentinel.read_log_files()
        alerts = self.sentinel.detect(events)
        report_path = self.root / "out" / "report.json"
        self.sentinel.write_report(events, alerts, report_path)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"], {"events": 1, "alerts": 1})


if __name__ == "__main__":
    unittest.main()
