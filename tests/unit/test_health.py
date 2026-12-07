from pyoctopus.config import Thresholds
from pyoctopus.services.alerts import CpuStatus
from pyoctopus.services.firewall_status import FirewallState
from pyoctopus.services.health import CRITICAL, HEALTHY, OK, UNKNOWN, WARNING, assess_health
from pyoctopus.services.monitoring import CpuStats, DiskInfo, MemoryStats
from pyoctopus.services.service_status import ServiceOverview

ENABLED = FirewallState("enabled", "")
NO_LIVE = FirewallState(None, "needs sudo")


def report(cpu=20.0, mem=30.0, disk=40.0, services=None, configured=ENABLED, live=NO_LIVE, cpu_level=None,
           **errors):
    return assess_health(
        cpu=CpuStats(percent=cpu, error=errors.get("cpu_error")),
        memory=MemoryStats(percent=mem, error=errors.get("mem_error")),
        root_disk=DiskInfo("/", "/dev/sda1", "ext4", percent=disk, error=errors.get("disk_error")),
        services=services if services is not None else ServiceOverview(running=("cron.service",)),
        firewall_configured=configured, firewall_live=live, thresholds=Thresholds(),
        cpu_status=None if cpu_level is None else CpuStatus(cpu_level, cpu),
    )


def status(rep, name):
    return next(c for c in rep.checks if c.name == name).status


def test_everything_fine_is_healthy():
    rep = report()
    assert rep.level == HEALTHY and rep.issues == () and rep.unavailable == ()
    assert [c.name for c in rep.checks] == ["CPU", "Memory", "Disk /", "Services", "Firewall"]


def test_resource_at_its_alert_level_is_a_warning():
    rep = report(disk=60.0)
    assert rep.level == WARNING
    assert [c.detail for c in rep.issues] == ["Disk / at 60.0% (alert level 60%)"]
    assert status(report(mem=59.9), "Memory") == OK


def test_memory_or_disk_near_exhaustion_is_critical():
    rep = report(disk=95.0, mem=70.0)
    assert rep.level == CRITICAL
    assert [c.detail for c in rep.issues] == ["Disk / at 95.0% (critical level 95%)",   # critical first
                                              "Memory at 70.0% (alert level 60%)"]
    assert report(mem=99.0).level == CRITICAL
    assert report(mem=94.9).level == WARNING


def test_cpu_check_follows_the_cpu_alert_level_not_the_single_reading():
    """A single high reading is not a problem; only the duration-based CPU alert levels are."""
    assert status(report(cpu=100.0), "CPU") == OK                        # no level yet (first reading)
    assert report(cpu=100.0, cpu_level="elevated").level == "healthy"    # elevated: information only
    assert report(cpu=72.0, cpu_level="elevated").checks[0].detail == "CPU elevated at 72.0%"
    rep = report(cpu=80.0, cpu_level="warning")
    assert rep.level == WARNING and [c.detail for c in rep.issues] == ["CPU warning at 80.0%"]
    rep = report(cpu=95.0, cpu_level="critical")
    assert rep.level == CRITICAL and [c.detail for c in rep.issues] == ["CPU critical at 95.0%"]
    assert report(cpu=10.0, cpu_level="normal").level == "healthy"


def test_failed_services_are_a_warning_and_names_are_capped():
    failed = tuple(f"s{i}.service" for i in range(5))
    rep = report(services=ServiceOverview(failed=failed))
    assert rep.level == WARNING
    assert rep.issues[0].detail == "5 failed service(s): s0.service, s1.service, s2.service +2 more"


def test_firewall_states():
    assert status(report(live=FirewallState("inactive", "")), "Firewall") == WARNING
    assert status(report(configured=FirewallState("disabled", "")), "Firewall") == WARNING
    assert status(report(configured=FirewallState(None, "not installed"), live=FirewallState("active", "")),
                  "Firewall") == OK
    assert status(report(), "Firewall") == OK                     # enabled at boot, live needs sudo
    assert status(report(configured=FirewallState(None, "not installed")), "Firewall") == UNKNOWN


def test_missing_essential_reading_is_never_reported_healthy():
    """Regression: with CPU unavailable the dashboard said 'Healthy — 4 of 5 checks passed'."""
    for errors in ({"cpu_error": "denied"}, {"mem_error": "x"}, {"disk_error": "x"}):
        assert report(**errors).level == UNKNOWN, errors
    assert report(mem=None).level == UNKNOWN


def test_optional_checks_unavailable_still_allow_healthy():
    rep = report(services=ServiceOverview(error="no systemd"), configured=FirewallState(None, "not installed"))
    assert rep.level == HEALTHY
    assert [c.name for c in rep.unavailable] == ["Services", "Firewall"]


def test_problems_are_still_reported_when_an_essential_reading_is_missing():
    rep = report(cpu=None, disk=97.0)
    assert rep.level == CRITICAL and status(rep, "CPU") == UNKNOWN


def test_nothing_measurable_is_unknown():
    rep = report(cpu=None, mem=None, disk=None, services=ServiceOverview(error="x"),
                 configured=FirewallState(None, "x"))
    assert rep.level == UNKNOWN
