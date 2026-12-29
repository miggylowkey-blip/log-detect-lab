"""Command-line interface for log-detect-lab."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from log_detect_lab.errors import DetectError
from log_detect_lab.evaluate import score_alerts
from log_detect_lab.parsers import parse_file
from log_detect_lab.rules import evaluate, load_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="log-detect", description="Run detection rules on synthetic logs.")
    parser.add_argument("--auth", type=Path)
    parser.add_argument("--http", type=Path)
    parser.add_argument("--rules", type=Path, default=Path("rules/detections.yaml"))
    parser.add_argument("--expect", nargs="*", default=None, help="expected rule IDs for scoring")
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        events = []
        errors: list[str] = []
        if args.auth:
            parsed, parse_errors = parse_file(args.auth.read_text(encoding="utf-8"), "auth")
            events.extend(parsed)
            errors.extend(parse_errors)
        if args.http:
            parsed, parse_errors = parse_file(args.http.read_text(encoding="utf-8"), "http")
            events.extend(parsed)
            errors.extend(parse_errors)
        events.sort(key=lambda event: event.timestamp)
        alerts = evaluate(events, load_rules(args.rules))
        report = {
            "event_count": len(events),
            "parse_errors": errors,
            "alert_count": len(alerts),
            "alerts": [
                {
                    "rule_id": alert.rule_id,
                    "title": alert.title,
                    "severity": alert.severity,
                    "technique": alert.technique,
                    "timestamp": alert.timestamp.isoformat(),
                    "summary": alert.summary,
                    "evidence": alert.evidence,
                }
                for alert in alerts
            ],
        }
        if args.expect is not None:
            report["score"] = score_alerts(alerts, set(args.expect))
    except (DetectError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"events={report['event_count']} alerts={report['alert_count']} parse_errors={len(errors)}")
        for alert in report["alerts"]:
            print(f"{alert['timestamp']} {alert['rule_id']} {alert['summary']}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
