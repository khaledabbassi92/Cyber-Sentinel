# Cyber-Sentinel 

**Cyber-Sentinel** is a lightweight, configuration-driven log collection and detection prototype. Version **1.0.0** provides a working baseline for ingesting application logs, normalizing events, applying simple detection rules, and exporting a JSON report.

## Features

- Multiple log sources configured in YAML.
- Paths resolved relative to the configuration file (no machine-specific paths).
- JSON-line and basic syslog parsing, with plain-text fallback.
- Normalized event fields: timestamp, host, application, source, severity, and message.
- Starter detections for authentication failures, privilege escalation, malware indicators, and network scanning.
- JSON report containing events, alerts, and summary counts.
- Standard-library test suite.

> This is a local log-analysis utility, not a production SIEM. It does not provide a live agent, centralized ingestion, correlation across hosts, authenticated access, or guaranteed threat detection. Detection rules are heuristic and require tuning.

## Requirements

- Python 3.10+
- pip

## Quick start

```bash
git clone https://github.com/khaledabbassi92/Cyber-Sentinel.git
cd Cyber-Sentinel
python -m venv .venv
```

Activate the environment:

```powershell
.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
source .venv/bin/activate
```

Install dependencies and run:

```bash
python -m pip install -r requirements.txt
python -m src.main --config config/input_sources.yaml --output sentinel-report.json
```

The sample configuration expects a log file at `logs/system.log`. Add the file or change the configured path to a log source available on your machine. Relative paths are resolved from the directory containing the YAML file.

## Configuration

```yaml
applications:
  - name: auth
    path: ../logs/auth.log
  - name: web
    path: ../logs/web.jsonl
```

Each non-empty line is treated as one event. JSON objects may use `timestamp` or `@timestamp`, `host` or `hostname`, `severity` or `level`, and `message`, `msg`, or `event`. Non-JSON lines are retained as message text; basic syslog headers are also recognized.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Detection rules

| Rule | Initial matching signals | Severity |
|---|---|---|
| `multiple_auth_failures` | failed password, authentication failure, login failed, invalid user | warning |
| `privilege_escalation` | sudo command, privilege escalation, became root | high |
| `malware_indicator` | malware, ransomware, trojan, backdoor | critical |
| `network_scan` | port scan, nmap, masscan | medium |

These are starter string-match rules, not a substitute for a mature detection engine. Review false positives and false negatives before operational use.

## Output

The default report is `sentinel-report.json`:

- `summary`: event and alert counts
- `events`: normalized log events
- `alerts`: rule matches with source and line information

## License

No license is currently declared. All rights remain with the repository owner until a license is added.
