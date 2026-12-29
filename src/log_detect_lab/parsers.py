"""Parsers for synthetic Linux auth logs and combined HTTP logs."""

from __future__ import annotations

import re
from datetime import datetime

from log_detect_lab.errors import ParseError
from log_detect_lab.models import Event

AUTH_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) "
    r"(?P<host>\S+) sshd\[(?P<pid>\d+)\]: (?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
ACCEPT_RE = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
HTTP_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]+" '
    r"(?P<status>\d{3}) (?P<size>\S+) \"[^\"]*\" \"(?P<ua>[^\"]*)\"$"
)


def parse_timestamp(value: str) -> datetime:
    if value.endswith("Z") and "T" in value:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)


def parse_auth_line(line: str) -> Event:
    match = AUTH_RE.match(line.strip())
    if not match:
        raise ParseError(f"unrecognized auth log line: {line}")
    message = match.group("msg")
    failed = FAILED_RE.search(message)
    accepted = ACCEPT_RE.search(message)
    if failed:
        event_type = "ssh_failed"
        user = failed.group("user")
        src_ip = failed.group("ip")
    elif accepted:
        event_type = "ssh_accepted"
        user = accepted.group("user")
        src_ip = accepted.group("ip")
    else:
        event_type = "ssh_other"
        user = None
        src_ip = None
    return Event(
        timestamp=parse_timestamp(match.group("ts")),
        source="auth",
        event_type=event_type,
        src_ip=src_ip,
        user=user,
        message=message,
        fields={"host": match.group("host")},
    )


def parse_http_line(line: str) -> Event:
    match = HTTP_RE.match(line.strip())
    if not match:
        raise ParseError(f"unrecognized HTTP log line: {line}")
    status = int(match.group("status"))
    path = match.group("path")
    event_type = "http_request"
    if status == 401:
        event_type = "http_unauthorized"
    elif ".." in path or "%2e%2e" in path.lower():
        event_type = "http_path_traversal"
    return Event(
        timestamp=parse_timestamp(match.group("ts")),
        source="http",
        event_type=event_type,
        src_ip=match.group("ip"),
        user=None,
        message=f"{match.group('method')} {path} {status}",
        fields={
            "method": match.group("method"),
            "path": path,
            "status": status,
            "user_agent": match.group("ua"),
        },
    )


def parse_file(path_text: str, kind: str) -> tuple[list[Event], list[str]]:
    parser = parse_auth_line if kind == "auth" else parse_http_line
    events: list[Event] = []
    errors: list[str] = []
    for number, line in enumerate(path_text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            events.append(parser(line))
        except ParseError as exc:
            errors.append(f"line {number}: {exc}")
    events.sort(key=lambda event: event.timestamp)
    return events, errors
