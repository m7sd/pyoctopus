from types import SimpleNamespace as NS

from textual.widgets import DataTable, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.core.results import Outcome
from pyoctopus.ui.screens.dashboard import DashboardView


def tile(app, name):
    return str(app.query_one(f"#tile-{name}", Static).render())


def table_text(app, table_id):
    table = app.query_one(table_id, DataTable)
    return " | ".join(str(cell) for row in range(table.row_count) for cell in table.get_row_at(row))


async def wait_for_refresh(pilot, view, runs=2):
    target = view.refresh_runs + runs
    for _ in range(100):
        await pilot.pause(0.05)
        if view.refresh_runs >= target and not view._refresh_busy:
            return
    raise AssertionError("dashboard did not refresh")


async def test_dashboard_shows_real_readings_from_monitor(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        view = app.query_one(DashboardView)
        await wait_for_refresh(pilot, view)
        assert "25.0%" in tile(app, "cpu") and "Load average: 0.50" in tile(app, "cpu")
        assert "RAM" in tile(app, "memory") and "2.0 GiB used of 8.0 GiB" in tile(app, "memory")
        assert "40.0%" in tile(app, "disk") and "60.0 GiB free" in tile(app, "disk")
        assert "Host: " in tile(app, "system") and "sudo not authenticated" in tile(app, "system")
        assert "0 active session(s)" in tile(app, "sessions")
        assert "Not scanned yet" in tile(app, "ssh") and "Security (6)" in tile(app, "ssh")
        assert "No audited actions yet." in table_text(app, "#dash-audit")
        assert "No alerts." in table_text(app, "#dash-alerts")


async def test_unavailable_readings_are_explicit_never_zero(app_context, fake_ps):
    fake_ps.fail["cpu_percent"] = OSError("cpu gone")
    fake_ps.fail["virtual_memory"] = OSError("meminfo gone")
    fake_ps.usage_errors["/"] = OSError("I/O error")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        for name in ("cpu", "memory", "disk"):
            assert "Unavailable:" in tile(app, name)
            assert "0.0%" not in tile(app, name)


async def test_firewall_tile_separates_configured_from_live(app_context, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        view = app.query_one(DashboardView)
        await wait_for_refresh(pilot, view)
        text = tile(app, "firewall")
        assert "Configured: enabled" in text
        assert "Live: unavailable" in text and "press 'a'" in text
        assert ("ufw", "status") not in [argv for argv, _ in fake_runner.calls]

        fake_runner.script(["ufw", "status"], stdout="Status: inactive\n")
        app_context.set_sudo_cached(True)
        await wait_for_refresh(pilot, view)
        text = tile(app, "firewall")
        assert "Configured: enabled" in text and "Live: inactive" in text


async def test_firewall_live_refused_by_sudo(app_context, fake_runner):
    # sudo's "a password is required": the cached credentials expired. The tile and the header say so,
    # and the next refresh asks for 'a' instead of repeating the refused command.
    fake_runner.script(["ufw", "status"], returncode=1, stderr="sudo: a password is required",
                       outcome=Outcome.DENIED)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        view = app.query_one(DashboardView)
        await wait_for_refresh(pilot, view)
        for _ in range(40):
            if "needs sudo authentication (press 'a')" in tile(app, "firewall"):
                break
            await pilot.pause(0.05)
        assert "Live status needs sudo authentication (press 'a')." in tile(app, "firewall")
        assert not app_context.sudo_available
        assert "sudo not authenticated" in str(app.query_one("#banner").render())
        refused = [argv for argv, _ in fake_runner.calls if argv == ("ufw", "status")]
        await wait_for_refresh(pilot, view)
        assert [argv for argv, _ in fake_runner.calls if argv == ("ufw", "status")] == refused


async def test_firewall_live_refused_for_another_reason(app_context, fake_runner):
    fake_runner.script(["ufw", "status"], returncode=1, stderr="sudo: tester is not allowed to run ufw",
                       outcome=Outcome.DENIED)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "sudo refused" in tile(app, "firewall")


async def test_threshold_alert_is_recorded_once_and_shown(app_context, fake_ps):
    fake_ps.vm = NS(total=100, used=95, available=5, percent=95.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        view = app.query_one(DashboardView)
        await wait_for_refresh(pilot, view, runs=4)
        alerts = app_context.system_events.recent(event_type="memory_threshold")
        assert len(alerts) == 1
        assert "Memory usage is 95.0%" in table_text(app, "#dash-alerts")
        assert any("Memory usage" in n.message for n in app._notifications)


async def test_recent_audit_entries_are_listed(app_context):
    app_context.audit.record_cancelled(module="monitoring", action="process.terminate", target="1234 (sleep)")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        text = table_text(app, "#dash-audit")
        assert "process.terminate" in text and "cancelled" in text and "1234 (sleep)" in text


async def test_system_provided_text_is_not_parsed_as_markup(app_context, fake_runner):
    hostile = "[/][bold red]evil"
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"],
                       stdout=f'[{{"session":"1","uid":1000,"user":"{hostile}","tty":"pts/0","class":"user"}}]')
    app_context.audit.record_cancelled(module="monitoring", action="process.terminate", target=hostile)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert hostile in tile(app, "sessions")
        assert hostile in table_text(app, "#dash-audit")


async def test_refresh_error_is_shown_not_fatal(app_context, monkeypatch):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        view = app.query_one(DashboardView)
        await wait_for_refresh(pilot, view, runs=1)

        def broken():
            raise RuntimeError("collector bug")
        monkeypatch.setattr(view, "collect", broken)
        await wait_for_refresh(pilot, view, runs=1)
        assert "refresh failed" in str(app.query_one("#dash-status", Static).render())
        assert app.return_code is None          # still running


SERVICES_CMD = ["systemctl", "list-units", "--type=service", "--state=running,failed", "--no-legend",
                "--no-pager", "--plain"]


def health(app):
    return str(app.query_one("#dash-health", Static).render())


async def test_health_is_healthy_when_every_check_passes(app_context, fake_runner):
    fake_runner.script(SERVICES_CMD, stdout="cron.service loaded active running Cron\n")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "Healthy — 5 of 5 checks passed" in health(app)
        assert "1 running" in tile(app, "services") and "0 failed" in tile(app, "services")


async def test_failed_service_needs_attention_and_its_name_is_sanitised(app_context, fake_runner):
    fake_runner.script(SERVICES_CMD, stdout="cron.service loaded active running Cron\n"
                                            "● ev\x1b]0;x\x07il.service loaded failed failed Evil\n")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "Warning — 1 failed service(s): ev\\x1b]0;x\\x07il.service" in health(app)
        assert "ev\\x1b]0;x\\x07il.service" in tile(app, "services")
        assert "\x1b" not in health(app) + tile(app, "services")


async def test_memory_near_exhaustion_is_critical(app_context, fake_ps):
    fake_ps.vm = NS(total=100, used=95, available=5, percent=95.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "Critical — Memory at 95.0% (critical level 95%)" in health(app)


async def test_missing_systemd_is_shown_as_unavailable(app_context, fake_runner):
    fake_runner.script(SERVICES_CMD, returncode=None, stderr="Command not found: systemctl", outcome=Outcome.ERROR)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "Unavailable: Service list unavailable: Command not found: systemctl" in tile(app, "services")
        assert "not checked: Services" in health(app)
        assert "0 running" not in tile(app, "services")


async def test_active_users_tile_lists_logged_in_users(app_context, fake_runner):
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"],
                       stdout='[{"session":"1","uid":1000,"user":"alice","tty":"pts/0","class":"user"},'
                              '{"session":"2","uid":1001,"user":"bob","tty":"pts/1","class":"user"}]')
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert app.query_one("#tile-sessions").border_title == "Active users"
        assert "2 active session(s)" in tile(app, "sessions") and "Users: alice, bob" in tile(app, "sessions")


async def test_database_error_is_shown_in_the_tables_not_fatal(app_context, monkeypatch):
    from pyoctopus.core.errors import DatabaseError

    def broken(*args, **kwargs):
        raise DatabaseError("database is locked")
    monkeypatch.setattr(app_context.audit, "recent", broken)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "Unavailable: database is locked" in table_text(app, "#dash-audit")
        assert "Unavailable: database is locked" in table_text(app, "#dash-alerts")
        assert "25.0%" in tile(app, "cpu") and app.return_code is None


async def test_unavailable_cpu_reading_is_not_shown_as_healthy(app_context, fake_ps):
    fake_ps.fail["cpu_percent"] = fake_ps.AccessDenied()
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "Unavailable" in tile(app, "cpu")
        assert "Unknown — essential readings unavailable: CPU" in health(app)
        assert "Healthy" not in health(app)


class StepClock:
    """Each alert evaluation is one reading, 2 s after the previous one, however fast the test refreshes."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        self.now += 2.0
        return self.now


def stepped_alerter(app_context):
    from pyoctopus.services.alerts import ThresholdAlerter, default_rules
    app_context.alerter = ThresholdAlerter(app_context.system_events,
                                           default_rules(app_context.settings.thresholds), clock=StepClock())


async def test_cpu_tile_shows_the_normal_status(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "25.0%" in tile(app, "cpu") and "Status: Normal" in tile(app, "cpu")


async def test_cpu_elevated_is_shown_without_a_notification(app_context, fake_ps):
    fake_ps.cpu_total = 72.0
    stepped_alerter(app_context)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView), runs=6)
        assert "Status: Elevated" in tile(app, "cpu")
        assert "Healthy" in health(app)
        assert not any("CPU" in n.title for n in app._notifications)
        assert app_context.system_events.recent() == [] or all(
            not e["event_type"].startswith("cpu") for e in app_context.system_events.recent())


async def test_cpu_counts_up_then_raises_one_prominent_critical_alert(app_context, fake_ps):
    fake_ps.cpu_total = 95.0
    stepped_alerter(app_context)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        view = app.query_one(DashboardView)
        await wait_for_refresh(pilot, view, runs=1)
        assert "Status: Elevated" in tile(app, "cpu")
        assert "90%+ for" in tile(app, "cpu") and "(critical at 15 s)" in tile(app, "cpu")
        await wait_for_refresh(pilot, view, runs=14)          # well past 15 s of readings
        assert "Status:  CRITICAL " in tile(app, "cpu")
        assert "Critical — CPU critical at 95.0%" in health(app)
        assert "CPU usage is 95.0%: at or above 90% for 15 s." in table_text(app, "#dash-alerts")
        critical = [n for n in app._notifications if n.title == "CRITICAL: CPU usage"]
        assert len(critical) == 1                             # once, not on every refresh
        assert critical[0].severity == "error" and "95.0%" in critical[0].message
        assert len(app_context.system_events.recent(event_type="cpu_critical")) == 1


async def test_cpu_recovery_is_notified_once(app_context, fake_ps):
    fake_ps.cpu_total = 95.0
    stepped_alerter(app_context)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        view = app.query_one(DashboardView)
        await wait_for_refresh(pilot, view, runs=10)
        assert app_context.alerter.cpu.level == "critical"
        fake_ps.cpu_total = 20.0
        app_context.monitor._samples.clear()                  # skip the 1 s sample cache
        await wait_for_refresh(pilot, view, runs=4)
        assert "Status: Normal" in tile(app, "cpu")
        recovered = [n for n in app._notifications if n.title == "CPU recovered"]
        assert len(recovered) == 1 and recovered[0].severity == "information"
