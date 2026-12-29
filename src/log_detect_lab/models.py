"""Shared event and alert models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    source: str
    event_type: str
    src_ip: str | None
    user: str | None
    message: str
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    severity: str
    technique: str
    timestamp: datetime
    summary: str
    evidence: list[str]
