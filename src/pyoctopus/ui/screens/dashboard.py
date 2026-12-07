"""Dashboard: a read-only summary. Detailed views live in System Monitoring."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Grid, VerticalScroll
from textual.widgets import DataTable, Static

from pyoctopus.context import AppContext
from pyoctopus.core.errors import DatabaseError
from pyoctopus.services.alerts import AlertUpdate
from pyoctopus.services.firewall_status import FirewallState
from pyoctopus.services.health import CRITICAL, ESSENTIAL, HEALTHY, UNKNOWN, WARNING, HealthReport, assess_health
from pyoctopus.services.monitoring import CpuStats, DiskInfo, HostInfo, MemoryStats, SessionStats
from pyoctopus.services.service_status import ServiceOverview
from pyoctopus.ui import format as fmt
from pyoctopus.ui.screens.live import LiveRefresh
from pyoctopus.ui.widgets.brand import BrandHeader

TILE_BAR = 14


@dataclass
class DashboardData:
    host: HostInfo
    cpu: CpuStats
    memory: MemoryStats
    root_disk: DiskInfo
    sessions: SessionStats
    firewall_configured: FirewallState
    firewall_live: FirewallState
    services: ServiceOverview
    health: HealthReport
    audit_rows: list[dict[str, Any]] | None
    alert_rows: list[dict[str, Any]] | None
    alerts: AlertUpdate
    db_error: str | None = None


class DashboardView(LiveRefresh, VerticalScroll):
    def __init__(self, ctx: AppContext) -> None:
        super().__init__(id="dashboard", classes="live-view")
        self.ctx = ctx
        self.refresh_interval = ctx.settings.refresh_interval

    def compose(self) -> ComposeResult:
        yield BrandHeader()
        yield Static("Dashboard", classes="module-title")
        yield Static(Text("System health: checking…", style="dim"), id="dash-health")
        with Grid(id="dash-tiles"):
            for tile_id, title in (("system", "System"), ("cpu", "CPU"), ("memory", "Memory"),
                                   ("disk", "Root filesystem (/)"), ("firewall", "Firewall (UFW)"),
                                   ("sessions", "Active users"), ("services", "Running services"),
                                   ("ssh", "SSH login failures")):
                tile = Static(Text("Loading…", style="dim"), id=f"tile-{tile_id}", classes="tile")
                tile.border_title = title
                yield tile
        yield Static("Recent audit entries", classes="section-title")
        yield DataTable(id="dash-audit", cursor_type="row", zebra_stripes=True)
        yield Static("Recent alerts", classes="section-title")
        yield DataTable(id="dash-alerts", cursor_type="row", zebra_stripes=True)
        yield Static("", id="dash-status", classes="status-line")

    def on_mount(self) -> None:
        self.query_one("#dash-audit", DataTable).add_columns("Time", "Module", "Action", "Target", "Outcome")
        self.query_one("#dash-alerts", DataTable).add_columns("Time", "Severity", "Event", "Message")

    # ---- worker thread

    def collect(self) -> DashboardData:
        ctx = self.ctx
        monitor = ctx.monitor
        cpu, memory, root = monitor.cpu(), monitor.memory(), monitor.root_disk()
        services = ctx.services.overview()
        firewall_configured = ctx.firewall.configured()
        firewall_live = ctx.firewall.live(ctx.sudo_available)
        alerts = ctx.alerter.evaluate({"cpu": cpu.percent, "memory": memory.percent, "disk:/": root.percent})
        db_error = None
        try:
            audit_rows = ctx.audit.recent(6)
            alert_rows = ctx.system_events.recent_alerts(6)
        except DatabaseError as exc:
            audit_rows = alert_rows = None
            db_error = str(exc)
        return DashboardData(
            host=monitor.host(), cpu=cpu, memory=memory, root_disk=root, sessions=monitor.sessions(),
            firewall_configured=firewall_configured, firewall_live=firewall_live, services=services,
            health=assess_health(cpu=cpu, memory=memory, root_disk=root, services=services,
                                 firewall_configured=firewall_configured, firewall_live=firewall_live,
                                 thresholds=ctx.settings.thresholds),
            audit_rows=audit_rows, alert_rows=alert_rows, alerts=alerts, db_error=db_error,
        )

    # ---- UI thread

    def apply(self, data: DashboardData) -> None:
        self._tile("system", self._system_text(data.host))
        self._tile("cpu", self._cpu_text(data.cpu))
        self._tile("memory", self._memory_text(data.memory))
        self._tile("disk", self._disk_text(data.root_disk))
        self._tile("firewall", self._firewall_text(data.firewall_configured, data.firewall_live))
        self._tile("sessions", self._sessions_text(data.sessions))
        self._tile("services", self._services_text(data.services))
        self._tile("ssh", self._ssh_text())
        self.query_one("#dash-health", Static).update(self._health_text(data.health))
        self._fill_audit(data.audit_rows, data.db_error)
        self._fill_alerts(data.alert_rows, data.db_error)
        self._notify_alerts(data.alerts)
        self.query_one("#dash-status", Static).update(
            Text(f"Updated {fmt.local_time_now()} · refresh every {self.refresh_interval:g} s", style="dim"))

    def discard(self, data: DashboardData) -> None:
        self._notify_alerts(data.alerts)

    def _notify_alerts(self, alerts: AlertUpdate) -> None:
        for message in alerts.raised:
            self.app.notify(message, title="Threshold alert", severity="warning", markup=False)
        for message in alerts.errors:
            self.app.notify(message, title="Alert not saved", severity="error", markup=False)

    def apply_error(self, error: BaseException) -> None:
        self.query_one("#dash-status", Static).update(
            fmt.unavailable(f"dashboard refresh failed ({type(error).__name__}: {error}); see the diagnostic log."))

    def _tile(self, tile_id: str, content: Text) -> None:
        self.query_one(f"#tile-{tile_id}", Static).update(content)

    def _ssh_text(self) -> Text:
        """From the latest Security scan (module 6); the Dashboard does not read the SSH log itself."""
        scanner = self.ctx.security_scanner
        result = scanner.last if scanner is not None else None
        if result is None:
            return Text("Not scanned yet: open Security (6) to scan the SSH log.", style="dim")
        found = {f.id: f for f in result.findings}
        logins, brute = found.get("ssh.failed_logins"), found.get("ssh.brute_force")
        text = Text()
        if logins is None:
            return text.append("SSH log unavailable (see Security, 6).", "yellow")
        text.append("Failed (24 h): ", "bold").append_text(fmt.clip(logins.value, 60)).append("\n")
        if brute is not None:
            style = {"FAIL": "bold red", "WARN": "yellow"}.get(brute.severity, "green")
            text.append("Brute force: ", "bold").append_text(fmt.clip(brute.value, 60, style)).append("\n")
        text.append(f"Scanned {result.finished.replace('T', ' ')[11:16]} · 6 for details", "dim")
        return text

    def _system_text(self, host: HostInfo) -> Text:
        p = self.ctx.privileges
        text = Text()
        text.append("Host: ", "bold").append(fmt.sanitize(host.hostname) + "\n")
        text.append("OS: ", "bold").append(fmt.sanitize(host.os_name or fmt.NA) + "\n")
        text.append("Kernel: ", "bold").append(fmt.sanitize(host.kernel or fmt.NA) + "\n")
        text.append("Uptime: ", "bold")
        text.append(fmt.duration(host.uptime_seconds) if host.error is None else fmt.sanitize(host.error))
        text.append("\nPrivilege: ", "bold").append(p.label, "green" if self.ctx.sudo_available else "yellow")
        return text

    def _cpu_text(self, cpu: CpuStats) -> Text:
        if cpu.error:
            return fmt.unavailable(cpu.error)
        text = fmt.bar(cpu.percent, TILE_BAR)
        if cpu.load_average:
            one, five, fifteen = cpu.load_average
            text.append(f"\nLoad average: {one:.2f} {five:.2f} {fifteen:.2f}")
        cores = cpu.logical_cores
        text.append(f"\nCores: {cores if cores is not None else fmt.NA}")
        for note in cpu.notes:
            text.append(f"\n{fmt.sanitize(note)}", "dim")
        return text

    def _memory_text(self, mem: MemoryStats) -> Text:
        if mem.error:
            return fmt.unavailable(mem.error)
        text = Text("RAM  ").append_text(fmt.bar(mem.percent, TILE_BAR))
        text.append(f"\n     {fmt.human_bytes(mem.used)} used of {fmt.human_bytes(mem.total)}")
        if mem.swap_percent is not None:
            text.append("\nSwap ").append_text(fmt.bar(mem.swap_percent, TILE_BAR))
        for note in mem.notes:
            text.append(f"\n{fmt.sanitize(note)}", "dim")
        return text

    def _disk_text(self, disk: DiskInfo) -> Text:
        if disk.error:
            return fmt.unavailable(disk.error)
        text = fmt.bar(disk.percent, TILE_BAR)
        text.append(f"\n{fmt.human_bytes(disk.used)} used of {fmt.human_bytes(disk.total)}")
        text.append(f"\n{fmt.human_bytes(disk.free)} free")
        return text

    def _firewall_text(self, configured: FirewallState, live: FirewallState) -> Text:
        styles = {"enabled": "green", "active": "green", "disabled": "red", "inactive": "red"}
        text = Text("Configured: ", "bold")
        text.append(configured.state or "unknown", styles.get(configured.state or "", "yellow"))
        text.append(f"\n  {fmt.sanitize(configured.detail)}", "dim")
        text.append("\nLive: ", "bold")
        text.append(live.state or "unavailable", styles.get(live.state or "", "yellow"))
        text.append(f"\n  {fmt.sanitize(live.detail)}", "dim")
        return text

    def _sessions_text(self, sessions: SessionStats) -> Text:
        if sessions.error:
            return fmt.unavailable(sessions.error)
        text = Text(f"{sessions.count} active session(s)", "bold")
        users = sorted({s.user for s in sessions.sessions if s.user})
        if users:
            text.append("\nUsers: " + ", ".join(fmt.sanitize(u) for u in users))
        text.append(f"\nSource: {fmt.sanitize(sessions.source)}", "dim")
        return text

    def _services_text(self, services: ServiceOverview) -> Text:
        if services.error:
            return fmt.unavailable(services.error)
        text = Text(f"{services.running_count} running", "bold")
        if services.failed:
            text.append(f"\n{services.failed_count} failed:", "red")
            for unit in services.failed[:4]:
                text.append(f"\n  {fmt.sanitize(unit)}", "red")
            if len(services.failed) > 4:
                text.append(f"\n  +{len(services.failed) - 4} more", "red")
        else:
            text.append("\n0 failed", "green")
        text.append("\nSource: systemctl (systemd)", "dim")
        return text

    @staticmethod
    def _health_text(report: HealthReport) -> Text:
        text = Text("System health: ", "bold")
        if report.level in (CRITICAL, WARNING):
            text.append("■ Critical" if report.level == CRITICAL else "■ Warning",
                        "bold red" if report.level == CRITICAL else "bold yellow")
            text.append(" — " + "; ".join(fmt.sanitize(c.detail) for c in report.issues))
        elif report.level == HEALTHY:
            passed = len(report.checks) - len(report.unavailable)
            text.append("■ Healthy", "bold green")
            text.append(f" — {passed} of {len(report.checks)} checks passed")
        else:
            missing = [c.name for c in report.unavailable if c.name in ESSENTIAL]
            text.append("■ Unknown", "bold")
            text.append(" — essential readings unavailable: " + ", ".join(missing) if missing
                        else " — no health check could be made")
        others = [c.name for c in report.unavailable if report.level != UNKNOWN or c.name not in ESSENTIAL]
        if others:
            text.append(" · not checked: " + ", ".join(others), "dim")
        return text

    def _fill_audit(self, rows: list[dict[str, Any]] | None, db_error: str | None) -> None:
        table = self.query_one("#dash-audit", DataTable)
        table.clear()
        if rows is None:
            table.add_row(fmt.unavailable(db_error or "database error"), "", "", "", "")
            return
        if not rows:
            table.add_row(Text("No audited actions yet.", style="dim"), "", "", "", "")
        for row in rows:
            table.add_row(fmt.plain(fmt.local_time(row["started_at"])), fmt.plain(row["module"]),
                          fmt.plain(row["action"]), fmt.plain(row["target"] or ""),
                          fmt.plain(row["outcome"], fmt.OUTCOME_STYLES.get(row["outcome"], "")))

    def _fill_alerts(self, rows: list[dict[str, Any]] | None, db_error: str | None) -> None:
        table = self.query_one("#dash-alerts", DataTable)
        table.clear()
        if rows is None:
            table.add_row(fmt.unavailable(db_error or "database error"), "", "", "")
            return
        if not rows:
            table.add_row(Text("No alerts.", style="dim"), "", "", "")
        for row in rows:
            style = "red" if row["severity"] == "error" else "yellow"
            table.add_row(fmt.plain(fmt.local_time(row["occurred_at"])), fmt.plain(row["severity"], style),
                          fmt.plain(row["event_type"]), fmt.plain(row["message"] or ""))
