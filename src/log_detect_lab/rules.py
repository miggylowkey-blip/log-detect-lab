"""Load and evaluate detection rules."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from log_detect_lab.errors import RuleError
from log_detect_lab.models import Alert, Event


def load_rules(path: Path) -> list[dict[str, Any]]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("rules"), list):
        raise RuleError("rule file must contain a rules list")
    rules = payload["rules"]
    for rule in rules:
        for field in ("id", "title", "severity", "technique", "type"):
            if field not in rule:
                raise RuleError(f"rule is missing {field}")
    return rules


def _window(rule: dict[str, Any]) -> timedelta:
    return timedelta(seconds=int(rule.get("window_seconds", 60)))


def evaluate(events: list[Event], rules: list[dict[str, Any]]) -> list[Alert]:
    alerts: list[Alert] = []
    for rule in rules:
        rule_type = rule["type"]
        if rule_type == "threshold":
            alerts.extend(_threshold(events, rule))
        elif rule_type == "sequence":
            alerts.extend(_sequence(events, rule))
        elif rule_type == "match":
            alerts.extend(_match(events, rule))
        else:
            raise RuleError(f"unsupported rule type: {rule_type}")
    alerts.sort(key=lambda alert: alert.timestamp)
    return alerts


def _match(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    alerts: list[Alert] = []
    expected = rule["event_type"]
    user_agent_contains = rule.get("user_agent_contains")
    for event in events:
        if expected == "http_path_traversal":
            path = str(event.fields.get("path", ""))
            if ".." not in path and "%2e%2e" not in path.lower():
                continue
        elif event.event_type != expected:
            continue
        if user_agent_contains and user_agent_contains.lower() not in str(
            event.fields.get("user_agent", "")
        ).lower():
            continue
        alerts.append(
            Alert(
                rule_id=rule["id"],
                title=rule["title"],
                severity=rule["severity"],
                technique=rule["technique"],
                timestamp=event.timestamp,
                summary=f"{rule['title']} from {event.src_ip}",
                evidence=[event.message],
            )
        )
    return alerts


def _threshold(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    expected = rule["event_type"]
    threshold = int(rule["threshold"])
    window = _window(rule)
    group_by = rule.get("group_by", "src_ip")
    buckets: dict[str, deque[Event]] = defaultdict(deque)
    fired: set[tuple[str, str]] = set()
    alerts: list[Alert] = []
    for event in events:
        if event.event_type != expected:
            continue
        key = str(getattr(event, group_by) or event.fields.get(group_by) or "unknown")
        bucket = buckets[key]
        bucket.append(event)
        while bucket and event.timestamp - bucket[0].timestamp > window:
            bucket.popleft()
        stamp = (rule["id"], key)
        if len(bucket) >= threshold and stamp not in fired:
            fired.add(stamp)
            alerts.append(
                Alert(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    technique=rule["technique"],
                    timestamp=event.timestamp,
                    summary=f"{rule['title']} for {key}: {len(bucket)} events",
                    evidence=[item.message for item in bucket],
                )
            )
        if len(bucket) < threshold:
            fired.discard(stamp)
    return alerts


def _sequence(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    first = rule["first_event_type"]
    second = rule["second_event_type"]
    threshold = int(rule.get("threshold", 1))
    window = _window(rule)
    failures: dict[str, deque[Event]] = defaultdict(deque)
    alerts: list[Alert] = []
    for event in events:
        key = event.src_ip or "unknown"
        if event.event_type == first:
            failures[key].append(event)
            while failures[key] and event.timestamp - failures[key][0].timestamp > window:
                failures[key].popleft()
            continue
        if event.event_type != second:
            continue
        bucket = failures[key]
        while bucket and event.timestamp - bucket[0].timestamp > window:
            bucket.popleft()
        if len(bucket) >= threshold:
            alerts.append(
                Alert(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    technique=rule["technique"],
                    timestamp=event.timestamp,
                    summary=f"{rule['title']} for {key}",
                    evidence=[item.message for item in bucket] + [event.message],
                )
            )
    return alerts
