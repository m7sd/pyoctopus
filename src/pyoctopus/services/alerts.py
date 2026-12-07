"""Threshold alerts for monitoring metrics, written to system_events only on state changes.

CPU has four levels (CpuRule, default values in config.Thresholds):

* normal below 70 %;
* elevated from 70 %: informational, shown on screen, never notified or recorded;
* warning once CPU has stayed at or above 75 % for 30 s;
* critical once CPU has stayed at or above 90 % for 15 s.

Going up needs the full duration: a reading below the level restarts its timer, so short spikes
never alert. Going down is immediate: a critical alert falls back to warning as soon as CPU is
below 90 % (while still at 75 % or more), and to elevated / normal as soon as it is below 75 %.
Each change between warning / critical and the levels below is notified and recorded once;
readings that keep the same level record nothing.

Memory and disk use AlertRule: a metric is "normal" until its value reaches the threshold for ``sustain``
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


NORMAL, ELEVATED, WARNING, CRITICAL = "normal", "elevated", "warning", "critical"
CPU_LEVELS = (NORMAL, ELEVATED, WARNING, CRITICAL)        # lowest first


@dataclass(frozen=True)
class CpuRule:
    elevated: float = 70.0
    warning: float = 75.0
    warning_seconds: float = 30.0
    critical: float = 90.0
    critical_seconds: float = 15.0


@dataclass(frozen=True)
class CpuStatus:
    """The CPU level after a reading, and the higher level a running timer is counting towards."""

    level: str
    percent: float
    pending: str | None = None          # WARNING or CRITICAL while its timer runs
    pending_threshold: float = 0.0      # that level's percentage
    pending_seconds: float = 0.0        # how long CPU has stayed at or above that level
    pending_needed: float = 0.0         # how long it must stay there to reach it


@dataclass(frozen=True)
class Notice:
    """One pop-up for the UI. severity is a Textual notification severity."""

    title: str
    message: str
    severity: str = "warning"           # "information", "warning" or "error"
    timeout: float = 5.0


@dataclass
class AlertUpdate:
    raised: list[str] = field(default_factory=list)
    recovered: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notices: list[Notice] = field(default_factory=list)
    cpu: CpuStatus | None = None


def default_rules(thresholds: Thresholds) -> dict[str, AlertRule | CpuRule]:
    return {
        "cpu": CpuRule(thresholds.cpu_elevated_percent, thresholds.cpu_warning_percent,
                       thresholds.cpu_warning_seconds, thresholds.cpu_critical_percent,
                       thresholds.cpu_critical_seconds),
        "memory": AlertRule("memory", "Memory usage", thresholds.memory_percent_alert),
        "disk": AlertRule("disk", "Disk usage", thresholds.disk_percent_alert),
    }


class CpuTracker:
    """The CPU level state machine. Not thread-safe on its own: ThresholdAlerter holds its lock."""

    def __init__(self, rule: CpuRule, max_gap: float) -> None:
        self.rule = rule
        self.max_gap = max_gap
        self.level = NORMAL
        self._warning_since: float | None = None
        self._critical_since: float | None = None
        self._last_sample: float | None = None

    def update(self, value: float, now: float) -> tuple[str, CpuStatus]:
        """Returns the previous level and the new status."""
        rule = self.rule
        if self._last_sample is not None and now - self._last_sample > self.max_gap:
            # Readings minutes apart (the view was hidden) say nothing about the time in between.
            self._warning_since = self._critical_since = None
        self._last_sample = now
        self._warning_since = self._since(self._warning_since, value >= rule.warning, now)
        self._critical_since = self._since(self._critical_since, value >= rule.critical, now)
        above_warning = 0.0 if self._warning_since is None else now - self._warning_since
        above_critical = 0.0 if self._critical_since is None else now - self._critical_since

        previous = self.level
        if self._critical_since is not None and (previous == CRITICAL or above_critical >= rule.critical_seconds):
            level = CRITICAL
        elif self._warning_since is not None and (previous in (WARNING, CRITICAL)
                                                  or above_warning >= rule.warning_seconds):
            level = WARNING
        elif value >= rule.elevated:
            level = ELEVATED
        else:
            level = NORMAL
        self.level = level

        pending: tuple[str, float, float, float] | None = None
        if level != CRITICAL and self._critical_since is not None:
            pending = (CRITICAL, rule.critical, above_critical, rule.critical_seconds)
        elif level not in (WARNING, CRITICAL) and self._warning_since is not None:
            pending = (WARNING, rule.warning, above_warning, rule.warning_seconds)
        if pending is None:
            return previous, CpuStatus(level, value)
        return previous, CpuStatus(level, value, *pending)

    @staticmethod
    def _since(since: float | None, above: bool, now: float) -> float | None:
        if not above:
            return None
        return now if since is None else since


class ThresholdAlerter:
    def __init__(self, repo: SystemEventRepository, rules: dict[str, AlertRule | CpuRule], *,
                 clock: Callable[[], float] = time.monotonic, max_gap: float = 10.0) -> None:
        self.repo = repo
        self.rules = rules
        self.max_gap = max_gap
        self._clock = clock
        cpu_rule = rules.get("cpu")
        self.cpu = CpuTracker(cpu_rule, max_gap) if isinstance(cpu_rule, CpuRule) else None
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
                if isinstance(rule, CpuRule):
                    self._evaluate_cpu(update, value, now)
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
                        update.notices.append(Notice("Threshold alert", message))
                elif value < rule.threshold - rule.recovery_margin:
                    self._alerting[key] = False
                    message = f"{subject} back to {value:.1f}% (below {rule.threshold - rule.recovery_margin:g}%)."
                    self._record(update, f"{rule.metric}_recovered", "info", message, key, value, rule)
                    update.recovered.append(message)
        return update

    def _evaluate_cpu(self, update: AlertUpdate, value: float, now: float) -> None:
        assert self.cpu is not None
        rule = self.cpu.rule
        previous, status = self.cpu.update(value, now)
        update.cpu = status
        level = status.level
        alerting = (WARNING, CRITICAL)
        if level == previous or (level not in alerting and previous not in alerting):
            return                      # same level, or normal <-> elevated: shown on screen only
        if level == CRITICAL:
            message = (f"CPU usage is {value:.1f}%: at or above {rule.critical:g}% "
                       f"for {rule.critical_seconds:g} s.")
            notice = Notice("CRITICAL: CPU usage", message, "error", timeout=10.0)
            event, severity, threshold = "cpu_critical", "error", rule.critical
        elif level == WARNING and previous == CRITICAL:
            message = (f"CPU usage eased to {value:.1f}%, below the critical level ({rule.critical:g}%) "
                       f"but still at warning level ({rule.warning:g}% or more).")
            notice = Notice("CPU warning", message, "warning")
            event, severity, threshold = "cpu_warning", "warning", rule.warning
        elif level == WARNING:
            message = (f"CPU usage is {value:.1f}%: at or above {rule.warning:g}% "
                       f"for {rule.warning_seconds:g} s.")
            notice = Notice("CPU warning", message, "warning")
            event, severity, threshold = "cpu_warning", "warning", rule.warning
        else:
            message = f"CPU usage back to {value:.1f}% (below the warning level, {rule.warning:g}%)."
            notice = Notice("CPU recovered", message, "information")
            event, severity, threshold = "cpu_recovered", "info", rule.warning
        self._save(update, event, severity, message,
                   {"key": "cpu", "value": round(value, 1), "level": level, "threshold": threshold})
        update.notices.append(notice)
        if level in alerting and CPU_LEVELS.index(level) > CPU_LEVELS.index(previous):
            update.raised.append(message)
        else:
            update.recovered.append(message)

    def _record(self, update: AlertUpdate, event_type: str, severity: str, message: str, key: str,
                value: float, rule: AlertRule) -> None:
        self._save(update, event_type, severity, message,
                   {"key": key, "value": round(value, 1), "threshold": rule.threshold})

    def _save(self, update: AlertUpdate, event_type: str, severity: str, message: str,
              metrics: dict[str, object]) -> None:
        try:
            self.repo.add(event_type=event_type, severity=severity, message=message, metrics=metrics)
        except DatabaseError as exc:
            log.error("Could not record alert %r: %s", message, exc)
            update.errors.append(f"Alert could not be saved to the database: {exc}")
