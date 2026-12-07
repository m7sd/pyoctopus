"""CPU levels: normal < 70 % <= elevated < 75 % (30 s) -> warning, 90 % (15 s) -> critical.

Readings are mocked values and time comes from a controllable clock, so no test depends on the
real CPU or waits for real seconds. Readings are 2 s apart, like the live refresh.
"""

import json

import pytest

from pyoctopus.config import Thresholds
from pyoctopus.db.repositories import SystemEventRepository
from pyoctopus.services.alerts import (
    CRITICAL,
    ELEVATED,
    NORMAL,
    WARNING,
    CpuRule,
    CpuTracker,
    ThresholdAlerter,
    default_rules,
)

STEP = 2.0          # seconds between readings (the monitoring interval)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def repo(db):
    return SystemEventRepository(db)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def alerter(repo, clock):
    return ThresholdAlerter(repo, default_rules(Thresholds()), clock=clock)


def feed(alerter, clock, *values):
    """One reading per value, STEP seconds apart; returns the AlertUpdate of each."""
    updates = []
    for value in values:
        updates.append(alerter.evaluate({"cpu": value}))
        clock.now += STEP
    return updates


def hold(alerter, clock, value, seconds):
    """Readings of ``value`` covering ``seconds`` (the first at 0 s, the last at ``seconds``)."""
    return feed(alerter, clock, *([value] * (int(seconds / STEP) + 1)))


def events(repo):
    return [(e["event_type"], e["severity"]) for e in reversed(repo.recent())]


def levels(updates):
    return [u.cpu.level for u in updates]


# ---- configuration

def test_default_configuration_matches_the_specification():
    t = Thresholds()
    assert (t.cpu_elevated_percent, t.cpu_warning_percent, t.cpu_warning_seconds,
            t.cpu_critical_percent, t.cpu_critical_seconds) == (70.0, 75.0, 30.0, 90.0, 15.0)
    assert default_rules(t)["cpu"] == CpuRule(70.0, 75.0, 30.0, 90.0, 15.0)


def test_monitoring_interval_is_two_seconds():
    """The live views read the CPU every refresh_interval (the test fixtures shorten it to 0.1 s)."""
    from dataclasses import fields

    from pyoctopus.config import Settings
    assert next(f.default for f in fields(Settings) if f.name == "refresh_interval") == 2.0


# ---- 1. below 70 %

def test_below_70_is_normal_and_silent(alerter, clock, repo):
    updates = hold(alerter, clock, 69.9, 120)
    assert set(levels(updates)) == {NORMAL}
    assert all(u.notices == [] and u.cpu.pending is None for u in updates)
    assert events(repo) == []


# ---- 2. 70-74 %

def test_70_to_74_is_elevated_information_only(alerter, clock, repo):
    updates = feed(alerter, clock, 70.0, 72.5, 74.9) + hold(alerter, clock, 74.9, 300)
    assert set(levels(updates)) == {ELEVATED}
    assert all(u.notices == [] for u in updates)          # shown on screen, never a pop-up
    assert events(repo) == []                              # and never recorded


# ---- 3. reaching 75 %

def test_reaching_75_starts_the_warning_timer_without_alerting(alerter, clock, repo):
    first = alerter.evaluate({"cpu": 75.0})
    assert first.cpu.level == ELEVATED and first.notices == []
    assert (first.cpu.pending, first.cpu.pending_threshold, first.cpu.pending_seconds,
            first.cpu.pending_needed) == (WARNING, 75.0, 0.0, 30.0)
    clock.now += STEP
    almost = feed(alerter, clock, *[80.0] * 14)[-1]          # 2 s .. 28 s
    assert almost.cpu.level == ELEVATED and almost.cpu.pending_seconds == 28.0
    assert events(repo) == []


# ---- 4. at or above 75 % for 30 s

def test_75_held_for_30_seconds_raises_one_warning(alerter, clock, repo):
    updates = hold(alerter, clock, 80.0, 30)
    assert levels(updates)[:-1] == [ELEVATED] * 15 and levels(updates)[-1] == WARNING
    notice = updates[-1].notices[0]
    assert notice.severity == "warning" and notice.title == "CPU warning"
    assert notice.message == "CPU usage is 80.0%: at or above 75% for 30 s."
    assert updates[-1].raised == [notice.message]
    assert events(repo) == [("cpu_warning", "warning")]
    stored = repo.recent()[0]
    assert json.loads(stored["metrics"]) == {"key": "cpu", "value": 80.0, "level": "warning", "threshold": 75.0}


def test_exactly_the_threshold_counts(alerter, clock, repo):
    hold(alerter, clock, 75.0, 30)
    assert alerter.cpu.level == WARNING


# ---- 5. reaching 90 %

def test_reaching_90_starts_the_critical_timer_without_alerting(alerter, clock, repo):
    update = alerter.evaluate({"cpu": 95.0})
    assert update.cpu.level == ELEVATED and update.notices == []
    assert (update.cpu.pending, update.cpu.pending_threshold, update.cpu.pending_needed) == (CRITICAL, 90.0, 15.0)
    assert events(repo) == []


# ---- 6. at or above 90 % for 15 s

def test_90_held_for_15_seconds_raises_one_critical_alert(alerter, clock, repo):
    updates = feed(alerter, clock, *[95.0] * 9)             # 0 s .. 16 s
    assert levels(updates)[:8] == [ELEVATED] * 8           # 0 s .. 14 s: not yet 15 s
    assert levels(updates)[8] == CRITICAL                  # 16 s
    assert sum(len(u.notices) for u in updates) == 1
    notice = next(n for u in updates for n in u.notices)
    assert notice.severity == "error" and notice.title == "CRITICAL: CPU usage" and notice.timeout == 10.0
    assert notice.message == "CPU usage is 95.0%: at or above 90% for 15 s."
    assert events(repo) == [("cpu_critical", "error")]


def test_critical_needs_15_full_seconds(repo):
    clock = Clock()
    alerter = ThresholdAlerter(repo, default_rules(Thresholds()), clock=clock)
    alerter.evaluate({"cpu": 99.0})
    clock.now += 7.0
    alerter.evaluate({"cpu": 99.0})
    clock.now += 7.9
    assert alerter.evaluate({"cpu": 99.0}).cpu.level == ELEVATED       # 14.9 s
    clock.now += 0.1
    assert alerter.evaluate({"cpu": 99.0}).cpu.level == CRITICAL


def test_critical_goes_straight_from_normal_without_a_warning_first(alerter, clock, repo):
    feed(alerter, clock, 10.0)
    hold(alerter, clock, 99.0, 16)
    assert events(repo) == [("cpu_critical", "error")]


# ---- 7. dropping below a level before its duration

def test_a_dip_below_75_restarts_the_warning_timer(alerter, clock, repo):
    hold(alerter, clock, 80.0, 28)                         # 28 s at 80 %
    dip = alerter.evaluate({"cpu": 74.0})
    assert dip.cpu.level == ELEVATED and dip.cpu.pending is None
    clock.now += STEP
    updates = hold(alerter, clock, 80.0, 28)               # another 28 s: still not 30 in a row
    assert set(levels(updates)) == {ELEVATED} and events(repo) == []
    feed(alerter, clock, 80.0)                             # 30 s since the dip
    assert events(repo) == [("cpu_warning", "warning")]


def test_a_dip_below_90_restarts_the_critical_timer(alerter, clock, repo):
    hold(alerter, clock, 95.0, 12)
    feed(alerter, clock, 85.0)                             # still >= 75: the warning timer keeps running
    updates = hold(alerter, clock, 95.0, 12)
    assert CRITICAL not in levels(updates)
    assert events(repo) == []
    assert updates[-1].cpu.pending == CRITICAL and updates[-1].cpu.pending_seconds == 12.0


def test_readings_minutes_apart_do_not_count_as_sustained(alerter, clock, repo):
    """The view was hidden in between: nothing is known about the CPU meanwhile."""
    feed(alerter, clock, 95.0)
    clock.now += 300
    assert alerter.evaluate({"cpu": 95.0}).cpu.level == ELEVATED
    assert events(repo) == []


# ---- 8. fluctuating around the levels

def test_fluctuating_around_75_never_warns(alerter, clock, repo):
    updates = feed(alerter, clock, *[76.0, 74.0] * 60)     # four minutes of 74 / 76
    assert set(levels(updates)) == {ELEVATED}
    assert events(repo) == [] and all(u.notices == [] for u in updates)


def test_fluctuating_around_90_while_above_75_warns_but_never_goes_critical(alerter, clock, repo):
    updates = feed(alerter, clock, *[92.0, 88.0] * 40)
    assert CRITICAL not in levels(updates)
    assert events(repo) == [("cpu_warning", "warning")]   # 75 %+ throughout, for more than 30 s


def test_fluctuating_around_70_changes_only_the_on_screen_level(alerter, clock, repo):
    updates = feed(alerter, clock, *[71.0, 69.0] * 10)
    assert levels(updates) == [ELEVATED, NORMAL] * 10
    assert events(repo) == [] and all(u.notices == [] for u in updates)


# ---- 9. no duplicate notifications

def test_a_sustained_warning_is_notified_once(alerter, clock, repo):
    updates = hold(alerter, clock, 80.0, 600)               # ten minutes at 80 %
    assert sum(len(u.notices) for u in updates) == 1
    assert events(repo) == [("cpu_warning", "warning")]
    assert set(levels(updates[15:])) == {WARNING}


def test_a_sustained_critical_alert_is_notified_once_even_as_the_value_moves(alerter, clock, repo):
    updates = feed(alerter, clock, *([95.0] * 8 + [91.0, 99.0, 93.5, 100.0] * 30))
    assert sum(len(u.notices) for u in updates) == 1
    assert events(repo) == [("cpu_critical", "error")]


# ---- 10. transitions

def test_full_cycle_normal_elevated_warning_critical_and_back(alerter, clock, repo):
    assert levels(feed(alerter, clock, 20.0)) == [NORMAL]
    assert levels(feed(alerter, clock, 72.0)) == [ELEVATED]
    assert levels(hold(alerter, clock, 80.0, 30))[-1] == WARNING
    critical = hold(alerter, clock, 95.0, 16)
    assert levels(critical)[-1] == CRITICAL and levels(critical)[:-1] == [WARNING] * 8

    eased = feed(alerter, clock, 85.0)[0]                  # below 90, still >= 75: back to warning
    assert eased.cpu.level == WARNING
    assert [n.title for n in eased.notices] == ["CPU warning"]
    assert "eased to 85.0%" in eased.notices[0].message and eased.recovered and not eased.raised

    recovered = feed(alerter, clock, 72.0)[0]              # below 75: elevated, the alert is over
    assert recovered.cpu.level == ELEVATED
    assert [(n.title, n.severity) for n in recovered.notices] == [("CPU recovered", "information")]
    assert recovered.notices[0].message == "CPU usage back to 72.0% (below the warning level, 75%)."

    assert levels(feed(alerter, clock, 30.0)) == [NORMAL]
    assert events(repo) == [("cpu_warning", "warning"), ("cpu_critical", "error"),
                            ("cpu_warning", "warning"), ("cpu_recovered", "info")]


def test_critical_drops_straight_to_normal(alerter, clock, repo):
    hold(alerter, clock, 99.0, 16)
    update = feed(alerter, clock, 5.0)[0]
    assert update.cpu.level == NORMAL
    assert [n.title for n in update.notices] == ["CPU recovered"]
    assert events(repo) == [("cpu_critical", "error"), ("cpu_recovered", "info")]


def test_warning_escalates_to_critical_after_15_s_at_90(alerter, clock, repo):
    hold(alerter, clock, 80.0, 30)
    updates = hold(alerter, clock, 95.0, 16)
    assert levels(updates)[:-1] == [WARNING] * 8 and levels(updates)[-1] == CRITICAL
    assert updates[-1].raised and updates[-1].notices[0].severity == "error"


def test_an_alert_can_be_raised_again_after_recovery(alerter, clock, repo):
    hold(alerter, clock, 80.0, 30)
    feed(alerter, clock, 50.0)
    hold(alerter, clock, 80.0, 30)
    assert events(repo) == [("cpu_warning", "warning"), ("cpu_recovered", "info"), ("cpu_warning", "warning")]


def test_a_high_level_survives_a_gap_while_cpu_stays_high(alerter, clock, repo):
    """Hiding the view does not fake a recovery: CPU still at 95 % keeps the critical level."""
    hold(alerter, clock, 95.0, 16)
    clock.now += 300
    assert alerter.evaluate({"cpu": 95.0}).notices == []
    assert alerter.cpu.level == CRITICAL
    assert events(repo) == [("cpu_critical", "error")]


# ---- robustness

def test_unavailable_readings_change_nothing(alerter, clock, repo):
    hold(alerter, clock, 80.0, 20)
    update = alerter.evaluate({"cpu": None})
    assert update.cpu is None and update.notices == []
    clock.now += STEP
    hold(alerter, clock, 80.0, 8)                          # 30 s of real readings in total
    assert alerter.cpu.level == WARNING


def test_database_failure_still_notifies_and_reports_the_error(alerter, clock, db):
    db.connection.execute("CREATE TRIGGER block BEFORE INSERT ON system_events "
                          "BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    db.connection.commit()
    updates = hold(alerter, clock, 99.0, 16)
    assert updates[-1].notices and updates[-1].errors
    assert "could not be saved" in updates[-1].errors[0]
    assert alerter.cpu.level == CRITICAL


def test_memory_and_disk_alerts_are_unchanged_and_notified(alerter, repo):
    update = alerter.evaluate({"cpu": 20.0, "memory": 95.0, "disk:/": 30.0})
    assert [(n.title, n.severity) for n in update.notices] == [("Threshold alert", "warning")]
    assert update.cpu.level == NORMAL
    assert events(repo) == [("memory_threshold", "warning")]


def test_custom_levels_are_respected(repo):
    clock = Clock()
    rule = CpuRule(elevated=50, warning=60, warning_seconds=4, critical=80, critical_seconds=2)
    tracker = CpuTracker(rule, max_gap=10)
    assert tracker.update(55, clock.now)[1].level == ELEVATED
    tracker.update(65, clock.now)
    clock.now += 4
    previous, status = tracker.update(65, clock.now)
    assert (previous, status.level) == (ELEVATED, WARNING)


def test_alerter_without_a_cpu_rule_ignores_cpu(repo):
    alerter = ThresholdAlerter(repo, {k: v for k, v in default_rules(Thresholds()).items() if k != "cpu"})
    update = alerter.evaluate({"cpu": 99.0})
    assert alerter.cpu is None and update.cpu is None and update.notices == []


def test_notify_alerts_shows_each_notice_and_each_save_error():
    from types import SimpleNamespace as NS

    from pyoctopus.services.alerts import AlertUpdate, Notice
    from pyoctopus.ui.screens.live import notify_alerts
    shown = []
    widget = NS(app=NS(notify=lambda message, **kw: shown.append((kw["title"], kw["severity"], message))))
    notify_alerts(widget, None)
    notify_alerts(widget, AlertUpdate(notices=[Notice("CRITICAL: CPU usage", "CPU 95%", "error", 10.0)],
                                      errors=["Alert could not be saved"]))
    assert shown == [("CRITICAL: CPU usage", "error", "CPU 95%"),
                     ("Alert not saved", "error", "Alert could not be saved")]
