"""Mouse support is optional and leads to the same actions and confirmations as the keyboard."""

from textual import events
from textual.widgets import DataTable

from pyoctopus.app import PyOctopusApp
from pyoctopus.ui.screens.monitoring import MonitoringView
from pyoctopus.ui.widgets.dialogs import ConfirmDialog
from pyoctopus.ui.widgets.help import HelpScreen
from tests.ui.test_dashboard import wait_for_refresh

SIZE = (120, 40)


async def test_clicking_a_module_opens_it(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.click("#nav-monitoring")
        await pilot.pause()
        assert app.current_module == "monitoring"
        await pilot.click("#nav-dashboard")
        await pilot.pause()
        assert app.current_module == "dashboard"


async def test_clicking_a_section_tab_switches_section(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2")
        await pilot.click("#--content-tab-tab-processes")
        await pilot.pause()
        assert app.query_one(MonitoringView).section == "processes"


async def test_clicked_terminate_still_needs_the_same_confirmation(app_context, fake_ps):
    proc = fake_ps.add_process(1234, name="sleep", uid=1000, create_time=5000.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2")
        await pilot.click("#--content-tab-tab-processes")
        await wait_for_refresh(pilot, app.query_one(MonitoringView), runs=1)
        table = app.query_one("#processes-table", DataTable)
        row = next(i for i in range(table.row_count) if str(table.get_row_at(i)[0]) == "1234")
        await pilot.click("#processes-table", offset=(4, row + 1))   # +1 skips the header row
        await pilot.pause()
        assert str(table.get_row_at(table.cursor_row)[0]) == "1234"
        await pilot.press("t")
        assert isinstance(app.screen, ConfirmDialog)
        await pilot.click("#cancel")
        await pilot.pause()
        assert app_context.audit.recent(1)[0]["outcome"] == "cancelled"
        assert proc.terminate_calls == 0


async def test_help_close_button_is_clickable(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("question_mark")
        await pilot.click("#close")
        await pilot.pause()
        assert not isinstance(app.screen, HelpScreen)


async def test_mouse_wheel_scrolls_the_process_table(app_context, fake_ps):
    for pid in range(2000, 2100):
        fake_ps.add_process(pid, name=f"worker{pid}", uid=1000, create_time=float(pid))
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2", "slash", "escape")
        view = app.query_one(MonitoringView)
        await wait_for_refresh(pilot, view, runs=1)
        table = app.query_one("#processes-table", DataTable)
        assert table.max_scroll_y > 0
        # Pilot has no public scroll helper; this posts real MouseScrollDown events at the table.
        await pilot._post_mouse_events([events.MouseScrollDown], "#processes-table", offset=(5, 5), times=3)
        await pilot.wait_for_scheduled_animations()
        # The 0.1 s test refresh rebuilds the table; its scroll position is restored right after, so wait
        # for it rather than sampling one instant (that sampling failed under strace's slowdown).
        for _ in range(40):
            if table.scroll_y > 0:
                break
            await pilot.pause(0.05)
        assert table.scroll_y > 0
