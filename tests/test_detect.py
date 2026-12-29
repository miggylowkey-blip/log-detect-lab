from pathlib import Path

import pytest

from log_detect_lab.cli import main
from log_detect_lab.evaluate import score_alerts
from log_detect_lab.parsers import parse_auth_line, parse_file, parse_http_line
from log_detect_lab.rules import evaluate, load_rules

ROOT = Path(__file__).resolve().parents[1]


def test_parse_auth_failure() -> None:
    event = parse_auth_line(
        "2026-12-29T10:00:01Z lab-node sshd[1001]: Failed password for invalid user admin from 203.0.113.10 port 53122 ssh2"
    )
    assert event.event_type == "ssh_failed"
    assert event.src_ip == "203.0.113.10"
    assert event.user == "admin"


def test_parse_http_traversal() -> None:
    event = parse_http_line(
        '198.51.100.8 - - [29/Dec/2026:10:00:20 +0000] "GET /../../etc/passwd HTTP/1.1" 404 64 "-" "Mozilla/5.0"'
    )
    assert event.event_type == "http_path_traversal"


def test_malformed_lines_are_collected() -> None:
    events, errors = parse_file("not a log line\n", "auth")
    assert events == []
    assert errors


def test_sample_corpus_fires_expected_rules() -> None:
    auth_events, auth_errors = parse_file((ROOT / "samples" / "auth.log").read_text(encoding="utf-8"), "auth")
    http_events, http_errors = parse_file((ROOT / "samples" / "access.log").read_text(encoding="utf-8"), "http")
    assert auth_errors == []
    assert http_errors == []
    alerts = evaluate(auth_events + http_events, load_rules(ROOT / "rules" / "detections.yaml"))
    score = score_alerts(
        alerts,
        {
            "ssh_bruteforce",
            "ssh_success_after_failures",
            "http_unauthorized_burst",
            "http_path_traversal",
            "http_scanner_ua",
        },
    )
    assert score["false_negatives"] == []
    assert score["false_positives"] == []
    assert score["recall"] == 1.0


def test_single_ssh_failure_is_not_bruteforce() -> None:
    events, _ = parse_file(
        "2026-12-29T10:01:00Z lab-node sshd[1003]: Failed password for miggy from 198.51.100.20 port 44001 ssh2\n",
        "auth",
    )
    alerts = evaluate(events, load_rules(ROOT / "rules" / "detections.yaml"))
    assert alerts == []


def test_cli_json(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "--auth",
            str(ROOT / "samples" / "auth.log"),
            "--http",
            str(ROOT / "samples" / "access.log"),
            "--rules",
            str(ROOT / "rules" / "detections.yaml"),
            "--json",
            "--expect",
            "ssh_bruteforce",
            "ssh_success_after_failures",
            "http_unauthorized_burst",
            "http_path_traversal",
            "http_scanner_ua",
        ]
    )
    assert code == 0
    assert '"alert_count": 5' in capsys.readouterr().out
