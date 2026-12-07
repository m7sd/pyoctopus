from textual.widgets import DataTable, Input, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.core.results import Outcome
from pyoctopus.ui.screens.dashboard import DashboardView
from pyoctopus.ui.screens.monitoring import MonitoringView, summarize_addresses
from pyoctopus.ui.widgets.dialogs import ConfirmDialog
from tests.ui.test_dashboard import wait_for_refresh


def rows(app, table_id):
    table = app.query_one(table_id, DataTable)
    return [[str(c) for c in table.get_row_at(i)] for i in range(table.row_count)]


async def open_tab(pilot, app, tab):
    await pilot.press("2")
    view = app.query_one(MonitoringView)
    app.query_one("#mon-tabs").active = f"tab-{tab}"
    await pilot.pause()
    await wait_for_refresh(pilot, view, runs=1)
    return view


async def test_only_the_visible_view_refreshes(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        dashboard = app.query_one(DashboardView)
        monitoring = app.query_one(MonitoringView)
        await wait_for_refresh(pilot, dashboard)
        assert dashboard.is_refreshing and not monitoring.is_refreshing
        assert monitoring.refresh_runs == 0

        await pilot.press("2")
        await wait_for_refresh(pilot, monitoring)
        assert monitoring.is_refreshing and not dashboard.is_refreshing
        paused_at = dashboard.refresh_runs
        await pilot.pause(0.4)
        assert dashboard.refresh_runs == paused_at

        await pilot.press("3")
        assert not monitoring.is_refreshing and not dashboard.is_refreshing
        stopped_at = monitoring.refresh_runs
        await pilot.pause(0.4)
        assert monitoring.refresh_runs == stopped_at

        await pilot.press("1")
        await wait_for_refresh(pilot, dashboard)
        assert dashboard.is_refreshing


async def test_only_the_active_tab_is_collected(app_context, fake_ps):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await open_tab(pilot, app, "network")
        before = fake_ps.calls.get("process_iter", 0)
        await pilot.pause(0.4)
        assert fake_ps.calls.get("process_iter", 0) == before
        await open_tab(pilot, app, "processes")
        assert fake_ps.calls["process_iter"] > before


async def test_each_tab_renders(app_context, fake_runner):
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"],
                       stdout='[{"session":"2","uid":1000,"user":"alice","tty":"tty2","class":"user"}]')
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await open_tab(pilot, app, "cpu")
        assert [r[0] for r in rows(app, "#cpu-table")] == ["cpu0", "cpu1"]
        await open_tab(pilot, app, "memory")
        assert rows(app, "#memory-table")[0][0] == "RAM"
        await open_tab(pilot, app, "disks")
        assert rows(app, "#disks-table")[0][:3] == ["/", "/dev/sda2", "ext4"]
        await open_tab(pilot, app, "network")
        assert rows(app, "#network-table")[0][:3] == ["eth0", "up", "192.0.2.10, +1 IPv6"]
        await open_tab(pilot, app, "connections")
        assert rows(app, "#connections-table")[0][:4] == ["tcp", "0.0.0.0:22", "-", "LISTEN"]
        await open_tab(pilot, app, "sessions")
        assert rows(app, "#sessions-table")[0][:2] == ["alice", "tty2"]


async def test_unavailable_tab_states(app_context, fake_ps):
    fake_ps.fail["net_connections"] = fake_ps.AccessDenied()
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await open_tab(pilot, app, "connections")
        assert "Unavailable: Listing connections requires root" in str(
            app.query_one("#connections-summary", Static).render())
        assert rows(app, "#connections-table") == []


def test_summarize_addresses():
    assert summarize_addresses((("IPv4", "10.0.0.1"), ("IPv6", "fe80::1"), ("IPv6", "fd00::2"))) == "10.0.0.1, +2 IPv6"
    assert summarize_addresses((("IPv6", "::1"),)) == "::1"
    assert summarize_addresses(()) == "-"


async def test_process_filter_and_sort(app_context, fake_ps):
    fake_ps.add_process(3000, name="nginx", username="www-data", uid=33, mem=9.0, create_time=3000.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        view = await open_tab(pilot, app, "processes")
        app.query_one("#proc-filter", Input).value = "www"
        await pilot.pause()
        assert [r[1] for r in rows(app, "#processes-table")] == ["nginx"]
        app.query_one("#proc-filter", Input).value = ""
        await pilot.pause()
        view.action_cycle_sort()
        assert view.sort == "memory"
        assert rows(app, "#processes-table")[0][1] == "nginx"


async def select_process(pilot, app, pid):
    view = await open_tab(pilot, app, "processes")
    table = app.query_one("#processes-table", DataTable)
    for index in range(table.row_count):
        if str(table.get_row_at(index)[0]) == str(pid):
            table.focus()
            table.move_cursor(row=index)
            await pilot.pause()
            return view
    raise AssertionError(f"pid {pid} not listed")


async def test_terminate_cancel_is_audited_and_sends_nothing(app_context, fake_ps):
    proc = fake_ps.add_process(1234, name="sleep", uid=1000, create_time=5000.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await select_process(pilot, app, 1234)
        await pilot.press("t")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmDialog)
        await pilot.press("n")
        await pilot.pause()
        assert proc.terminate_calls == 0
        assert app_context.audit.recent(1)[0]["outcome"] == "cancelled"


async def test_terminate_confirmed_is_verified_and_audited(app_context, fake_ps):
    proc = fake_ps.add_process(1234, name="sleep", uid=1000, create_time=5000.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        await select_process(pilot, app, 1234)
        await pilot.press("t")
        await pilot.pause()
        await pilot.press("y")
        for _ in range(40):
            await pilot.pause(0.05)
            if app_context.audit.recent(1) and app_context.audit.recent(1)[0]["outcome"] != "pending":
                break
        assert proc.terminate_calls == 1
        assert app_context.audit.recent(1)[0]["outcome"] == "success"
        assert any("exited after SIGTERM" in n.message for n in app._notifications)


async def test_other_users_process_shows_exact_sudo_command(app_context, fake_ps):
    fake_ps.add_process(4321, name="nginx", username="www-data", uid=33, create_time=6000.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await select_process(pilot, app, 4321)
        await pilot.press("t")
        await pilot.pause()
        texts = [str(s.render()) for s in app.screen.query(Static)]
        assert "Command: sudo -n -- kill -s TERM 4321" in texts


async def test_terminating_pid_1_is_refused_without_dialog(app_context, fake_ps):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        await select_process(pilot, app, 1)
        await pilot.press("t")
        await pilot.pause()
        assert not isinstance(app.screen, ConfirmDialog)
        assert any("PID 1" in n.message for n in app._notifications)
        assert app_context.audit.recent() == []


async def test_terminate_outside_processes_tab_does_nothing(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        view = await open_tab(pilot, app, "cpu")
        view.action_terminate()
        await pilot.pause()
        assert not isinstance(app.screen, ConfirmDialog)
        assert any("Processes tab" in n.message for n in app._notifications)


async def test_typing_in_filter_does_not_trigger_shortcuts(app_context, fake_ps):
    fake_ps.add_process(1234, name="sleep", uid=1000, create_time=5000.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await open_tab(pilot, app, "processes")
        app.query_one("#proc-filter", Input).focus()
        await pilot.press("t", "q", "s", "1")
        assert app.query_one("#proc-filter", Input).value == "tqs1"
        assert app.current_module == "monitoring" and not isinstance(app.screen, ConfirmDialog)
        assert app.return_code is None


async def test_quit_while_refreshing_shuts_down_cleanly(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await pilot.press("2")
        await pilot.pause(0.05)
        await pilot.press("q")
    assert app.return_code == 0


async def test_sudo_kill_refusal_is_reported(app_context, fake_ps, fake_runner):
    fake_ps.add_process(4321, name="nginx", username="www-data", uid=33, create_time=6000.0)
    fake_runner.script(["kill", "-s", "TERM", "4321"], returncode=1,
                       stderr="sudo: a password is required", outcome=Outcome.DENIED)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        await select_process(pilot, app, 4321)
        await pilot.press("t")
        await pilot.pause()
        await pilot.press("y")
        for _ in range(40):
            await pilot.pause(0.05)
            if any("not delivered" in n.message for n in app._notifications):
                break
        assert app_context.audit.recent(1)[0]["outcome"] == "denied"
        assert any("not delivered" in n.message for n in app._notifications)


async def test_result_arriving_after_view_is_hidden_is_not_rendered(app_context, fake_ps, monkeypatch):
    """Regression: a refresh that finished after switching modules used to redraw the hidden view."""
    import threading
    from types import SimpleNamespace as NS

    fake_ps.vm = NS(total=100, used=95, available=5, percent=95.0)
    gate = threading.Event()
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        dashboard = app.query_one(DashboardView)
        await wait_for_refresh(pilot, dashboard, runs=1)
        real_collect = dashboard.collect
        rendered = []
        monkeypatch.setattr(dashboard, "collect", lambda: (gate.wait(5), real_collect())[1])
        monkeypatch.setattr(dashboard, "apply", lambda data: rendered.append(data))
        app_context.alerter._alerting.clear()          # let the next sample raise a fresh alert
        dashboard._refresh_busy = False
        dashboard.refresh_now()
        await pilot.pause(0.05)
        await pilot.press("3")                          # hide the dashboard while collection is blocked
        assert not dashboard.is_refreshing
        gate.set()
        for _ in range(40):
            await pilot.pause(0.05)
            if not dashboard._refresh_busy:
                break
        assert rendered == []
        assert any("Memory usage is 95.0%" in n.message for n in app._notifications)


async def test_cancel_with_failing_audit_still_sends_nothing(app_context, fake_ps, monkeypatch):
    from pyoctopus.core.errors import DatabaseError

    proc = fake_ps.add_process(1234, name="sleep", uid=1000, create_time=5000.0)

    def broken(plan):
        raise DatabaseError("disk full")
    monkeypatch.setattr(app_context.terminator, "record_cancelled", broken)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        await select_process(pilot, app, 1234)
        await pilot.press("t", "n")
        await pilot.pause()
        assert proc.terminate_calls == 0
        assert any("nothing was sent" in n.message and "could not be audited" in n.message
                   for n in app._notifications)


async def test_cpu_tab_shows_the_cpu_status(app_context, fake_ps):
    from tests.ui.test_dashboard import stepped_alerter
    fake_ps.cpu_total = 80.0
    stepped_alerter(app_context)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        view = await open_tab(pilot, app, "cpu")
        summary = str(app.query_one("#cpu-summary", Static).render())
        assert "Status: Elevated" in summary and "75%+ for" in summary and "(warning at 30 s)" in summary
        await wait_for_refresh(pilot, view, runs=17)
        assert "Status: WARNING" in str(app.query_one("#cpu-summary", Static).render())
        warnings = [n for n in app._notifications if n.title == "CPU warning"]
        assert len(warnings) == 1 and "80.0%" in warnings[0].message


async def test_each_refresh_is_applied_once(app_context, monkeypatch):
    """Regression: the view also called LiveRefresh's handler, which Textual already calls, so each
    refresh was rendered twice and each alert pop-up appeared twice."""
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        view = await open_tab(pilot, app, "cpu")
        applied = []
        real_apply = view.apply
        monkeypatch.setattr(view, "apply", lambda result: (applied.append(id(result)), real_apply(result)))
        await wait_for_refresh(pilot, view, runs=3)
        assert applied and len(applied) == len(set(applied))
