"""Threshold alerts for monitoring metrics, written to system_events only on state changes.

A metric is "normal" until its value reaches the threshold for ``sustain``
consecutive samples, which records one warning. It returns to "normal" only
when the value falls below ``threshold - recovery_margin``, which records one
info event. Repeated refreshes in the same state write nothing.

Samples only arrive while the Dashboard or System Monitoring is visible. If
more than ``max_gap`` seconds pass between two samples of a metric, its
"consecutive samples" streak restarts, so readings separated by minutes
are never counted as sustained load.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from pyoctopus.config import Thresholds
from pyoctopus.core.errors import DatabaseError
from pyoctopus.db.repositories import SystemEventRepository

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class AlertRule:
    metric: str            # "cpu", "memory", "disk"
    label: str
    threshold: float
    sustain: int = 1
    recovery_margin: float = 5.0


@dataclass
class AlertUpdate:
    raised: list[str] = field(default_factory=list)
    recovered: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def default_rules(thresholds: Thresholds) -> dict[str, AlertRule]:
    return {
        # A single 2-second CPU spike is normal; require ~6 s sustained load.
        "cpu": AlertRule("cpu", "CPU usage", thresholds.cpu_percent_alert, sustain=3),
        "memory": AlertRule("memory", "Memory usage", thresholds.memory_percent_alert),
        "disk": AlertRule("disk", "Disk usage", thresholds.disk_percent_alert),
    }


class ThresholdAlerter:
    def __init__(self, repo: SystemEventRepository, rules: dict[str, AlertRule], *,
                 clock: Callable[[], float] = time.monotonic, max_gap: float = 10.0) -> None:
        self.repo = repo
        self.rules = rules
        self.max_gap = max_gap
        self._clock = clock
        self._lock = threading.Lock()
        self._alerting: dict[str, bool] = {}
        self._streak: dict[str, int] = {}
        self._last_sample: dict[str, float] = {}

    def evaluate(self, values: dict[str, float | None]) -> AlertUpdate:
        """``values`` maps keys such as "cpu", "memory" or "disk:/var" to a percentage or None."""
        update = AlertUpdate()
        now = self._clock()
        with self._lock:
            for key, value in values.items():
                rule = self.rules.get(key.split(":", 1)[0])
                if rule is None or value is None:
                    continue
                last = self._last_sample.get(key)
                if last is not None and now - last > self.max_gap:
                    self._streak[key] = 0
                self._last_sample[key] = now
                subject = rule.label if ":" not in key else f"{rule.label} on {key.split(':', 1)[1]}"
                if not self._alerting.get(key, False):
                    streak = self._streak.get(key, 0) + 1 if value >= rule.threshold else 0
                    self._streak[key] = streak
                    if streak >= rule.sustain:
                        self._alerting[key] = True
                        self._streak[key] = 0
                        message = f"{subject} is {value:.1f}% (threshold {rule.threshold:g}%)."
                        self._record(update, f"{rule.metric}_threshold", "warning", message, key, value, rule)
                        update.raised.append(message)
                elif value < rule.threshold - rule.recovery_margin:
                    self._alerting[key] = False
                    message = f"{subject} back to {value:.1f}% (below {rule.threshold - rule.recovery_margin:g}%)."
                    self._record(update, f"{rule.metric}_recovered", "info", message, key, value, rule)
                    update.recovered.append(message)
        return update

    def _record(self, update: AlertUpdate, event_type: str, severity: str, message: str, key: str,
                value: float, rule: AlertRule) -> None:
        try:
            self.repo.add(event_type=event_type, severity=severity, message=message,
                          metrics={"key": key, "value": round(value, 1), "threshold": rule.threshold})
        except DatabaseError as exc:
            log.error("Could not record alert %r: %s", message, exc)
            update.errors.append(f"Alert could not be saved to the database: {exc}")
