"""Cyber-Sentinel: a small, configurable log collection and detection tool."""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

SEVERITY_MAP = {
    "emerg": "critical", "alert": "critical", "crit": "critical",
    "critical": "critical", "err": "error", "error": "error",
    "warning": "warning", "warn": "warning", "notice": "info",
    "info": "info", "debug": "debug",
}
SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<message>.*)$"
)
DETECTION_RULES = [
    ("multiple_auth_failures", re.compile(r"(?:failed password|authentication failure|login failed|invalid user)", re.I), "warning"),
    ("privilege_escalation", re.compile(r"(?:sudo:.*COMMAND=|privilege escalation|became root)", re.I), "high"),
    ("malware_indicator", re.compile(r"(?:malware|ransomware| trojan |backdoor)", re.I), "critical"),
    ("network_scan", re.compile(r"(?:port scan|nmap scan|masscan)", re.I), "medium"),
]


class SentinelError(Exception):
    """Raised for invalid configuration or unreadable input."""


class Sentinel:
    def __init__(self, config_path: str | Path):
        self.config_path = Path(config_path).expanduser().resolve()
        self.config = self.load_inputs_config(self.config_path)

    @staticmethod
    def load_inputs_config(file_path: str | Path) -> dict[str, Any]:
        path = Path(file_path).expanduser()
        try:
            with path.open("r", encoding="utf-8") as stream:
                config = yaml.safe_load(stream) or {}
        except OSError as exc:
            raise SentinelError(f"Cannot read config '{path}': {exc}") from exc
        except yaml.YAMLError as exc:
            raise SentinelError(f"Invalid YAML in '{path}': {exc}") from exc
        if not isinstance(config, dict):
            raise SentinelError("Configuration root must be a YAML mapping.")
        applications = config.get("applications", [])
        if not isinstance(applications, list):
            raise SentinelError("'applications' must be a list.")
        for index, item in enumerate(applications):
            if not isinstance(item, dict) or not item.get("path"):
                raise SentinelError(f"applications[{index}] must contain a path.")
        return config

    def make_paths_list(self, metadata: dict[str, Any] | None = None) -> list[Path]:
        config = metadata or self.config
        paths = []
        for item in config.get("applications", []):
            path = Path(str(item["path"])).expanduser()
            if not path.is_absolute():
                path = self.config_path.parent / path
            paths.append(path.resolve())
        return paths

    @staticmethod
    def _normalise_event(raw: dict[str, Any], source: Path, application: str) -> dict[str, Any]:
        message = str(raw.get("message", raw.get("msg", raw.get("event", ""))))
        severity = str(raw.get("severity", raw.get("level", "info"))).lower()
        return {
            "timestamp": str(raw.get("timestamp", raw.get("@timestamp", datetime.now(timezone.utc).isoformat()))),
            "host": str(raw.get("host", raw.get("hostname", "unknown"))),
            "application": application,
            "source": str(source),
            "severity": SEVERITY_MAP.get(severity, severity),
            "message": message,
        }

    def parse_log_line(self, line: str, source: Path, application: str) -> dict[str, Any]:
        text = line.strip()
        if not text:
            return self._normalise_event({"message": ""}, source, application)
        try:
            payload = json.loads(text)
            if isinstance(payload, dict):
                return self._normalise_event(payload, source, application)
        except json.JSONDecodeError:
            pass
        match = SYSLOG_RE.match(text)
        if match:
            fields = match.groupdict()
            return self._normalise_event({
                "timestamp": fields.get("timestamp") or "",
                "host": fields.get("host") or "unknown",
                "message": fields.get("message") or "",
            }, source, application)
        return self._normalise_event({"message": text}, source, application)

    def read_log_files(self, files_paths: list[Path] | None = None) -> list[dict[str, Any]]:
        events = []
        configured = self.config.get("applications", [])
        paths = files_paths or self.make_paths_list()
        for index, path in enumerate(paths):
            app = str(configured[index].get("name", path.stem)) if index < len(configured) else path.stem
            if not path.is_file():
                print(f"[warning] Missing log file: {path}", file=sys.stderr)
                continue
            try:
                with path.open("r", encoding="utf-8", errors="replace") as stream:
                    for line_number, line in enumerate(stream, 1):
                        if line.strip():
                            event = self.parse_log_line(line, path, app)
                            event["line"] = line_number
                            events.append(event)
            except OSError as exc:
                print(f"[warning] Cannot read {path}: {exc}", file=sys.stderr)
        return events

    @staticmethod
    def detect(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        alerts = []
        for event in events:
            message = event["message"]
            for rule_name, pattern, severity in DETECTION_RULES:
                if pattern.search(message):
                    alerts.append({
                        "rule": rule_name,
                        "severity": severity,
                        "source": event["source"],
                        "line": event.get("line"),
                        "timestamp": event["timestamp"],
                        "message": message,
                    })
        return alerts

    @staticmethod
    def write_report(events: list[dict[str, Any]], alerts: list[dict[str, Any]], output: str | Path) -> None:
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {"events": len(events), "alerts": len(alerts)},
            "events": events,
            "alerts": alerts,
        }
        destination = Path(output).expanduser()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect, normalize, and inspect application/system logs.")
    parser.add_argument("-c", "--config", default="config/input_sources.yaml", help="YAML input configuration")
    parser.add_argument("-o", "--output", default="sentinel-report.json", help="JSON report destination")
    args = parser.parse_args()
    try:
        sentinel = Sentinel(args.config)
        events = sentinel.read_log_files()
        alerts = sentinel.detect(events)
        sentinel.write_report(events, alerts, args.output)
    except SentinelError as exc:
        parser.error(str(exc))
    print(f"Processed {len(events)} events; generated {len(alerts)} alerts.")
    print(f"Report: {Path(args.output).resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
