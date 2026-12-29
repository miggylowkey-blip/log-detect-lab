"""Evaluate detections against labeled synthetic cases."""

from __future__ import annotations

from typing import Any

from log_detect_lab.models import Alert


def score_alerts(alerts: list[Alert], expected_rule_ids: set[str]) -> dict[str, Any]:
    observed = {alert.rule_id for alert in alerts}
    true_positives = sorted(observed & expected_rule_ids)
    false_positives = sorted(observed - expected_rule_ids)
    false_negatives = sorted(expected_rule_ids - observed)
    precision = (
        len(true_positives) / (len(true_positives) + len(false_positives))
        if true_positives or false_positives
        else 1.0
    )
    recall = (
        len(true_positives) / (len(true_positives) + len(false_negatives))
        if true_positives or false_negatives
        else 1.0
    )
    return {
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": precision,
        "recall": recall,
    }
