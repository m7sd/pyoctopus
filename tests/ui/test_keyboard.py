"""Keyboard-first navigation: every implemented feature is reachable without a mouse."""

from textual.widgets import Button, DataTable, Input, ListView

from pyoctopus.app import PyOctopusApp
from pyoctopus.ui.modules import MODULES
from pyoctopus.ui.screens.monitoring import SECTIONS, MonitoringView
from pyoctopus.ui.widgets.dialogs import ConfirmDialog
from pyoctopus.ui.widgets.help import SHORTCUTS, HelpScreen
from tests.ui.test_dashboard import wait_for_refresh

SIZE = (120, 40)


def focus_is_inside(app, module_id):
    widget = app.focused
    while widget is not None:
        if widget.id == module_id:
            return True
        widget = widget.parent
    return False


def shown_keys(app):
    """What the footer shows: the key labels of the enabled, visible bindings."""
    return {app.get_key_display(active.binding) for active in app.screen.active_bindings.values()
            if active.binding.show and active.enabled}


async def wait_for_audit(pilot, audit):
    for _ in range(40):
        await pilot.pause(0.05)
        if audit.recent(1) and audit.recent(1)[0]["outcome"] != "pending":
            return audit.recent(1)[0]
    raise AssertionError("no finished audit entry")


async def test_starts_in_the_menu(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE):
        assert app.focused is app.query_one("#nav", ListView)
        assert app.current_module == "dashboard"


async def test_enter_opens_module_and_esc_returns_to_menu(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        nav = app.query_one("#nav", ListView)
        await pilot.press("down", "enter")
        assert app.current_module == "monitoring"
        assert focus_is_inside(app, "monitoring")
        await pilot.press("escape")
        assert app.focused is nav and app.current_module == "monitoring"
        await pilot.press("escape")                     # Esc in the menu is harmless
        assert app.focused is nav and app.return_code is None


async def test_every_module_opens_from_the_menu_with_arrows_and_enter(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        nav = app.query_one("#nav", ListView)
        await pilot.press("enter")
        assert app.current_module == MODULES[0].id and focus_is_inside(app, MODULES[0].id)
        for module in MODULES[1:]:
            await pilot.press("escape")
            assert app.focused is nav
            await pilot.press("down", "enter")
            assert app.current_module == module.id
            assert focus_is_inside(app, module.id), module.id
        await pilot.press("escape", *["up"] * (len(MODULES) - 1), "enter")
        assert app.current_module == MODULES[0].id


async def test_number_keys_move_focus_into_the_module(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        for module in MODULES:
            await pilot.press(module.key)
            assert app.current_module == module.id and focus_is_inside(app, module.id)


async def test_brackets_cycle_monitoring_sections(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2")
        view = app.query_one(MonitoringView)
        visited = []
        for _ in SECTIONS:
            visited.append(view.section)
            await pilot.press("right_square_bracket")
        assert visited == [key for key, _ in SECTIONS]
        assert view.section == "cpu"                    # wrapped around
        await pilot.press("left_square_bracket")
        assert view.section == "sessions"


async def test_refresh_keeps_the_keyboard_cursor_in_other_tables(app_context):
    """Regression: each refresh rebuilt the table and moved the cursor back to the first row."""
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2")
        view = app.query_one(MonitoringView)
        await wait_for_refresh(pilot, view, runs=1)
        table = app.query_one("#cpu-table", DataTable)
        table.focus()
        await pilot.press("down")
        assert table.cursor_row == 1
        await wait_for_refresh(pilot, view, runs=2)
        assert table.cursor_row == 1


async def test_brackets_work_while_a_table_has_focus(app_context):
    """Regression (Stage 4.2): with focus in a table, ']' used to bounce back to the same section."""
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2", "slash", "escape")                   # focus: process table
        view = app.query_one(MonitoringView)
        await pilot.press("right_square_bracket")
        await pilot.pause(0.2)
        assert view.section == "sessions" and app.query_one("#mon-tabs").active == "tab-sessions"
        assert app.focused is app.query_one("#sessions-table", DataTable)
        await pilot.press("left_square_bracket")
        await pilot.pause(0.2)
        assert view.section == "processes" and app.focused is app.query_one("#processes-table", DataTable)


async def test_keyboard_only_process_termination(app_context, fake_ps):
    proc = fake_ps.add_process(1234, name="sleep", uid=1000, create_time=5000.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2", "slash")
        view = app.query_one(MonitoringView)
        assert view.section == "processes" and app.focused is app.query_one("#proc-filter", Input)
        await wait_for_refresh(pilot, view, runs=1)
        await pilot.press(*"sleep", "enter")
        table = app.query_one("#processes-table", DataTable)
        assert app.focused is table and str(table.get_row_at(table.cursor_row)[0]) == "1234"
        await pilot.press("t")
        assert isinstance(app.screen, ConfirmDialog)
        assert app.focused.id == "cancel"               # the safe choice is selected first
        await pilot.press("left")
        assert isinstance(app.focused, Button) and app.focused.id == "confirm"
        await pilot.press("enter")
        assert (await wait_for_audit(pilot, app_context.audit))["outcome"] == "success"
        assert proc.terminate_calls == 1


async def test_dialog_arrows_then_esc_cancels(app_context, fake_ps):
    proc = fake_ps.add_process(1234, name="sleep", uid=1000, create_time=5000.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2", "slash")
        await wait_for_refresh(pilot, app.query_one(MonitoringView), runs=1)
        await pilot.press(*"sleep", "enter", "t", "left", "right")
        assert app.focused.id == "cancel"
        await pilot.press("escape")
        assert not isinstance(app.screen, ConfirmDialog)
        assert app_context.audit.recent(1)[0]["outcome"] == "cancelled"
        assert proc.terminate_calls == 0


async def test_esc_leaves_filter_then_returns_to_menu(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2", "slash", *"ro")
        await pilot.press("escape")
        assert app.focused is app.query_one("#processes-table", DataTable)
        assert app.query_one("#proc-filter", Input).value == "ro"   # the filter is kept
        await pilot.press("escape")
        assert app.focused is app.query_one("#nav", ListView)


async def test_shortcut_characters_typed_into_the_filter_stay_text(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2", "slash")
        await pilot.press("1", "question_mark", "left_square_bracket", "right_square_bracket", "slash",
                          "s", "t", "a", "q")
        assert app.query_one("#proc-filter", Input).value == "1?[]/staq"
        assert app.current_module == "monitoring" and app.query_one(MonitoringView).section == "processes"
        assert len(app.screen_stack) == 1 and app.return_code is None
        assert app_context.audit.recent() == []         # 'a' did not start sudo authentication


async def test_sort_and_terminate_are_offered_only_on_the_processes_tab(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2")
        assert {"s", "t"}.isdisjoint(shown_keys(app))
        await pilot.press("s")
        assert app.query_one(MonitoringView).sort == "cpu"
        await pilot.press("slash", "escape")
        assert {"s", "t", "/", "[ ]"} <= shown_keys(app)


async def test_footer_shows_esc_only_outside_the_menu(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        assert "esc" not in shown_keys(app)
        assert {"↑↓", "⏎", "?", "a", "q"} <= shown_keys(app)
        await pilot.press("1")
        assert "esc" in shown_keys(app)


async def test_help_documents_every_key_the_footer_shows(app_context):
    def normalise(keys):
        return keys.lower().replace(" ", "").replace("⏎", "enter")

    documented = "|".join(normalise(keys) for _, rows in SHORTCUTS for keys, _ in rows)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        seen = set(shown_keys(app))                     # menu
        await pilot.press("1")
        seen |= shown_keys(app)                         # dashboard
        await pilot.press("2", "slash")
        seen |= shown_keys(app)                         # filter
        await pilot.press("escape")
        seen |= shown_keys(app)                         # process list
        missing = [key for key in seen if normalise(key) not in documented]
        assert missing == []


async def test_help_opens_blocks_shortcuts_and_closes(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpScreen)
        await pilot.press("3", "a")
        assert app.current_module == "dashboard" and app_context.audit.recent() == []
        await pilot.press("escape")
        assert not isinstance(app.screen, HelpScreen)
        await pilot.press("question_mark", "enter")     # Enter presses the focused Close button
        assert not isinstance(app.screen, HelpScreen)


async def test_focus_is_visible(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        nav = app.query_one("#nav", ListView)
        assert nav.styles.border_right[0] == "double"
        await pilot.press("enter")                      # open the Dashboard
        dashboard = app.query_one("#dashboard")
        assert app.focused is dashboard
        assert dashboard.styles.border_left[0] == "solid" and nav.styles.border_right[0] == "solid"
        await pilot.press("2", "slash", "escape")
        assert app.query_one("#processes-table", DataTable).styles.border_left[0] == "solid"
