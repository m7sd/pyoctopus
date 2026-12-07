"""Overall system health for the dashboard, derived only from readings that were actually taken.

Each check is "ok", "warning", "critical" or "unknown" (the reading was unavailable).

* critical: memory or the root filesystem is at or above its critical level (95 % by default),
  i.e. close to exhaustion, or the CPU alert is at its critical level (90 %+ for 15 s).
* warning: memory or / reached its alert level (the threshold-alert level, 60 % by default), the
  CPU alert is at its warning level (75 %+ for 30 s), a systemd service has failed, or UFW is
  inactive / disabled at boot. Elevated CPU (70 %+) is informational and stays "ok".

The overall level is the worst check, with one rule against false reassurance: CPU, memory and
the root filesystem are essential, so if any of them is unavailable the result is "unknown",
never "healthy". Services and firewall can be unavailable on legitimate setups (no systemd in
a container, no UFW), so they are listed as "not checked" without blocking "healthy".

Memory and disk checks apply to the current sample; unlike the threshold alerts, no sustained
period is required. The CPU check follows the CPU alert level (services/alerts.py), so the health
line, the CPU tile and the CPU notifications always agree.
"""

from __future__ import annotations

from dataclasses import dataclass

from pyoctopus.config import Thresholds
from pyoctopus.services.alerts import CRITICAL as CPU_CRITICAL
from pyoctopus.services.alerts import ELEVATED as CPU_ELEVATED
from pyoctopus.services.alerts import WARNING as CPU_WARNING
from pyoctopus.services.alerts import CpuStatus
from pyoctopus.services.firewall_status import FirewallState
from pyoctopus.services.monitoring import CpuStats, DiskInfo, MemoryStats
from pyoctopus.services.service_status import ServiceOverview

OK, WARNING, CRITICAL, UNKNOWN = "ok", "warning", "critical", "unknown"
HEALTHY = "healthy"
ESSENTIAL = ("CPU", "Memory", "Disk /")
FAILED_NAMES_SHOWN = 3


@dataclass(frozen=True)
class HealthCheck:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class HealthReport:
    level: str
    checks: tuple[HealthCheck, ...]

    @property
    def issues(self) -> tuple[HealthCheck, ...]:
        """Critical checks first, then warnings."""
        return (tuple(c for c in self.checks if c.status == CRITICAL)
                + tuple(c for c in self.checks if c.status == WARNING))

    @property
    def unavailable(self) -> tuple[HealthCheck, ...]:
        return tuple(c for c in self.checks if c.status == UNKNOWN)


def _usage(name: str, percent: float | None, error: str | None, alert: float,
           critical: float | None = None) -> HealthCheck:
    if error or percent is None:
        return HealthCheck(name, UNKNOWN, f"{name} usage unavailable")
    if critical is not None and percent >= critical:
        return HealthCheck(name, CRITICAL, f"{name} at {percent:.1f}% (critical level {critical:g}%)")
    if percent >= alert:
        return HealthCheck(name, WARNING, f"{name} at {percent:.1f}% (alert level {alert:g}%)")
    return HealthCheck(name, OK, f"{name} at {percent:.1f}%")


def _cpu(cpu: CpuStats, status: CpuStatus | None) -> HealthCheck:
    if cpu.error or cpu.percent is None:
        return HealthCheck("CPU", UNKNOWN, "CPU usage unavailable")
    level = status.level if status is not None else None
    if level == CPU_CRITICAL:
        return HealthCheck("CPU", CRITICAL, f"CPU critical at {cpu.percent:.1f}%")
    if level == CPU_WARNING:
        return HealthCheck("CPU", WARNING, f"CPU warning at {cpu.percent:.1f}%")
    if level == CPU_ELEVATED:
        return HealthCheck("CPU", OK, f"CPU elevated at {cpu.percent:.1f}%")
    return HealthCheck("CPU", OK, f"CPU at {cpu.percent:.1f}%")


def _services(services: ServiceOverview) -> HealthCheck:
    if services.error:
        return HealthCheck("Services", UNKNOWN, "service list unavailable")
    if services.failed:
        names = ", ".join(services.failed[:FAILED_NAMES_SHOWN])
        more = len(services.failed) - FAILED_NAMES_SHOWN
        if more > 0:
            names += f" +{more} more"
        return HealthCheck("Services", WARNING, f"{len(services.failed)} failed service(s): {names}")
    return HealthCheck("Services", OK, "no failed services")


def _firewall(configured: FirewallState, live: FirewallState) -> HealthCheck:
    if live.state == "inactive":
        return HealthCheck("Firewall", WARNING, "UFW is not active")
    if configured.state == "disabled":
        return HealthCheck("Firewall", WARNING, "UFW is disabled at boot")
    if live.state == "active":
        return HealthCheck("Firewall", OK, "UFW active")
    if configured.state == "enabled":
        return HealthCheck("Firewall", OK, "UFW enabled at boot (live state needs sudo)")
    return HealthCheck("Firewall", UNKNOWN, "UFW state unavailable")


def assess_health(*, cpu: CpuStats, memory: MemoryStats, root_disk: DiskInfo, services: ServiceOverview,
                  firewall_configured: FirewallState, firewall_live: FirewallState,
                  thresholds: Thresholds, cpu_status: CpuStatus | None = None) -> HealthReport:
    """cpu_status is the CPU alert level after this reading (ThresholdAlerter); None counts as normal."""
    checks = (
        _cpu(cpu, cpu_status),
        _usage("Memory", memory.percent, memory.error, thresholds.memory_percent_alert,
               thresholds.memory_percent_critical),
        _usage("Disk /", root_disk.percent, root_disk.error, thresholds.disk_percent_alert,
               thresholds.disk_percent_critical),
        _services(services),
        _firewall(firewall_configured, firewall_live),
    )
    statuses = {c.status for c in checks}
    if CRITICAL in statuses:
        level = CRITICAL
    elif WARNING in statuses:
        level = WARNING
    elif any(c.status == UNKNOWN for c in checks if c.name in ESSENTIAL) or OK not in statuses:
        level = UNKNOWN
    else:
        level = HEALTHY
    return HealthReport(level, checks)
