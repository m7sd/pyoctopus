import json

import pytest

from pyoctopus.config import Thresholds
from pyoctopus.db.repositories import SystemEventRepository
from pyoctopus.services.alerts import AlertRule, ThresholdAlerter, default_rules


@pytest.fixture
def repo(db):
    return SystemEventRepository(db)


@pytest.fixture
def alerter(repo):
    return ThresholdAlerter(repo, default_rules(Thresholds()))


def events(repo):
    return [(e["event_type"], e["severity"]) for e in reversed(repo.recent())]


def test_below_threshold_records_nothing(alerter, repo):
    for _ in range(10):
        alerter.evaluate({"memory": 50.0, "disk:/": 59.9})
    assert events(repo) == []


def test_crossing_records_one_warning_and_repeats_record_nothing(alerter, repo):
    first = alerter.evaluate({"memory": 95.0})
    assert len(first.raised) == 1 and "Memory usage is 95.0%" in first.raised[0]
    for _ in range(20):
        assert alerter.evaluate({"memory": 97.0}).raised == []
    assert events(repo) == [("memory_threshold", "warning")]
    metrics = json.loads(repo.recent()[0]["metrics"])
    assert metrics == {"key": "memory", "value": 95.0, "threshold": 60.0}


def test_recovery_needs_margin_then_records_info(alerter, repo):
    alerter.evaluate({"memory": 95.0})
    assert alerter.evaluate({"memory": 57.0}).recovered == []     # inside hysteresis band (55-60)
    update = alerter.evaluate({"memory": 50.0})
    assert len(update.recovered) == 1
    assert events(repo) == [("memory_threshold", "warning"), ("memory_recovered", "info")]


def test_second_crossing_after_recovery_alerts_again(alerter, repo):
    for value in (95.0, 50.0, 96.0):
        alerter.evaluate({"memory": value})
    assert [e[0] for e in events(repo)] == ["memory_threshold", "memory_recovered", "memory_threshold"]


def sustained_rules():
    """A rule that needs 3 consecutive samples (CPU has its own duration-based levels: test_cpu_alerts.py)."""
    return {"load": AlertRule("load", "Load", 90.0, sustain=3)}


def test_sustained_rule_needs_consecutive_samples(repo):
    alerter = ThresholdAlerter(repo, sustained_rules())
    alerter.evaluate({"load": 99.0})
    alerter.evaluate({"load": 99.0})
    alerter.evaluate({"load": 10.0})          # spike ends: streak resets
    alerter.evaluate({"load": 99.0})
    alerter.evaluate({"load": 99.0})
    assert events(repo) == []
    assert alerter.evaluate({"load": 99.0}).raised
    assert events(repo) == [("load_threshold", "warning")]


def test_unavailable_values_do_not_change_state(alerter, repo):
    alerter.evaluate({"memory": None, "cpu": None})
    alerter.evaluate({"memory": 95.0})
    alerter.evaluate({"memory": None})
    alerter.evaluate({"memory": 95.0})
    assert events(repo) == [("memory_threshold", "warning")]


def test_each_disk_is_tracked_separately(alerter, repo):
    update = alerter.evaluate({"disk:/": 95.0, "disk:/var": 50.0})
    assert update.raised == ["Disk usage on / is 95.0% (threshold 60%)."]
    alerter.evaluate({"disk:/": 95.0, "disk:/var": 92.0})
    assert len(events(repo)) == 2


def test_unknown_metric_is_ignored(alerter, repo):
    alerter.evaluate({"temperature": 120.0})
    assert events(repo) == []


def test_database_failure_is_reported_not_raised(alerter, db):
    db.connection.execute("CREATE TRIGGER block BEFORE INSERT ON system_events "
                          "BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    db.connection.commit()
    update = alerter.evaluate({"memory": 95.0})
    assert update.raised and update.errors
    assert "could not be saved" in update.errors[0]
    assert alerter.evaluate({"memory": 95.0}).errors == []      # no retry storm on every refresh


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_streak_resets_after_a_gap_between_samples(repo):
    """Regression: high samples minutes apart (screen hidden in between) must not count as sustained."""
    clock = Clock()
    alerter = ThresholdAlerter(repo, sustained_rules(), clock=clock)
    alerter.evaluate({"load": 99.0})
    clock.now += 2
    alerter.evaluate({"load": 99.0})
    clock.now += 300                             # user looked at another module for five minutes
    assert alerter.evaluate({"load": 99.0}).raised == []
    clock.now += 2
    alerter.evaluate({"load": 99.0})
    clock.now += 2
    assert alerter.evaluate({"load": 99.0}).raised
    assert events(repo) == [("load_threshold", "warning")]
