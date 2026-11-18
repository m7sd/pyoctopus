"""Security (module 6), Stage 7.1: the security posture screen. The scan reads the fake host tree
from tests/conftest.py (security_root) and runs nothing on this machine."""

from contextlib import contextmanager

import pytest
from textual.widgets import DataTable, Input, ListView, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.services.security_audit import SSHD_EFFECTIVE
from pyoctopus.ui.screens.dashboard import DashboardView
from pyoctopus.ui.screens.security import HINT, FindingDetailsScreen, SecurityView
from pyoctopus.ui.widgets.help import SHORTCUTS, HelpScreen
from tests.ui.test_branding import footer_line, screen_lines
from tests.ui.test_users_view import wait_for_screen, wait_until

SIZE = (140, 50)


async def open_security(pilot, app):
    await pilot.press("6")
    view = app.query_one(SecurityView)
    await wait_until(pilot, lambda: view.result is not None and not view._refresh_busy)
    return view


def rows(app):
    table = app.query_one("#security-table", DataTable)
    return [[str(c) for c in table.get_row_at(i)] for i in range(table.row_count)]


def scans(app_context):
    return [e for e in app_context.audit.recent(module="security") if e["action"] == "security.scan"]


async def test_scan_results_are_listed_worst_first(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_security(pilot, app)
        table = rows(app)
        assert table[0][:3] == ["FAIL", "SSH", "PermitRootLogin"] and table[0][3] == "yes [sshd_config]"
        severities = [r[0] for r in table]
        assert severities == sorted(severities, key=["FAIL", "WARN", "INFO", "PASS"].index) and len(table) == 22
        text = "\n".join(screen_lines(app))
        assert "13 passed · 5 warnings · 1 failed · 3 info · scanned 2026-11-18 12:00:00 (no sudo)" in text
        assert "sudo is not authenticated" in text and HINT in text
        assert app.focused is app.query_one("#security-table")
        (entry,) = scans(app_context)
        assert entry["outcome"] == "success" and entry["message"] == "13 passed · 5 warnings · 1 failed"


async def test_filter_and_navigation(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_security(pilot, app)
        await pilot.press("slash", *"kernel")
        assert app.focused is app.query_one("#sec-filter", Input)
        assert {r[1] for r in rows(app)} == {"Kernel"} and len(rows(app)) == 5
        await pilot.press("enter")
        assert app.focused is app.query_one("#security-table")
        await pilot.press("slash", "escape")                         # Esc in the filter: back to the table
        assert app.focused is app.query_one("#security-table")
        app.query_one("#sec-filter", Input).value = "warn"
        await pilot.pause()
        assert {r[0] for r in rows(app)} == {"WARN"}
        await pilot.press("escape")
        assert app.focused is app.query_one("#nav", ListView)
        await pilot.press("6", "7")
        assert app.current_module == "audit"


async def test_details_show_risk_values_and_remediation(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_security(pilot, app)
        await pilot.press("enter")
        dialog = await wait_for_screen(pilot, app, FindingDetailsScreen)
        text = str(dialog.query_one("#sec-details-text", Static).render())
        assert "Severity: FAIL" in text and "Current: yes [sshd_config]" in text and "Recommended: no" in text
        assert "Why it matters" in text and "sudo sshd -t && sudo systemctl reload ssh" in text
        assert "PyOctopus does not apply this change" in text
        await pilot.press("escape")
        await wait_until(pilot, lambda: not isinstance(app.screen, FindingDetailsScreen))
        table = app.query_one("#security-table", DataTable)
        table.move_cursor(row=table.row_count - 1)                       # a PASS finding
        await pilot.press("enter")
        dialog = await wait_for_screen(pilot, app, FindingDetailsScreen)
        assert "Nothing to do." in str(dialog.query_one("#sec-details-text", Static).render())
        await pilot.press("enter")                                       # the Close button
        await wait_until(pilot, lambda: not isinstance(app.screen, FindingDetailsScreen))


async def test_rescan_keeps_the_selection_and_is_audited(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_security(pilot, app)
        table = app.query_one("#security-table", DataTable)
        table.move_cursor(row=3)
        selected = rows(app)[3]
        first = view.result
        await pilot.press("r")
        await wait_until(pilot, lambda: view.result is not first and not view._refresh_busy)
        assert rows(app)[table.cursor_row] == selected and len(scans(app_context)) == 2
        await pilot.press("1", "6")                                      # showing it again does not re-scan
        await pilot.pause(0.2)
        assert len(scans(app_context)) == 2


async def test_rescan_while_scanning_is_refused(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_security(pilot, app)
        view._refresh_busy = True
        view.action_rescan()
        await wait_until(pilot, lambda: any("already running" in n.message for n in app._notifications))
        view._refresh_busy = False


async def test_authenticating_sudo_rescans_with_effective_values(app_context, fake_runner, monkeypatch):
    fake_runner.script(list(SSHD_EFFECTIVE), stdout="permitrootlogin no\n")
    fake_runner.script(["ufw", "status"], stdout="Status: active\n")
    monkeypatch.setattr("pyoctopus.app.sudo_credentials_cached", lambda runner: True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_security(pilot, app)

        @contextmanager
        def fake_suspend():
            yield
        monkeypatch.setattr(app, "suspend", fake_suspend)
        await pilot.press("a")
        await wait_until(pilot, lambda: view.result.sudo and not view._refresh_busy)
        assert ["PASS", "SSH", "PermitRootLogin", "no [effective (sshd -T)]"] in rows(app)
        assert "(sudo)" in "\n".join(screen_lines(app)) and len(scans(app_context)) == 2


async def test_authenticating_elsewhere_rescans_when_next_shown(app_context, monkeypatch):
    monkeypatch.setattr("pyoctopus.app.sudo_credentials_cached", lambda runner: True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_security(pilot, app)
        await pilot.press("escape", "1")

        @contextmanager
        def fake_suspend():
            yield
        monkeypatch.setattr(app, "suspend", fake_suspend)
        await pilot.press("a")
        await pilot.pause(0.2)
        assert len(scans(app_context)) == 1                              # not visible: not scanned yet
        await pilot.press("6")
        await wait_until(pilot, lambda: view.result.sudo and not view._refresh_busy)
        assert len(scans(app_context)) == 2


async def test_scan_failure_is_shown(app_context, monkeypatch):
    def broken():
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(app_context.security_scanner, "scan", broken)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("6")
        await wait_until(pilot, lambda: "security scan failed" in str(app.query_one("#sec-summary", Static).render()))
        assert "RuntimeError: disk on fire" in str(app.query_one("#sec-summary", Static).render())


async def test_dashboard_shows_the_latest_ssh_results(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_security(pilot, app)
        await pilot.press("escape", "1")
        dashboard = app.query_one(DashboardView)
        dashboard.refresh_now()
        tile = app.query_one("#tile-ssh", Static)
        await wait_until(pilot, lambda: "Failed (24 h)" in str(tile.render()))
        text = str(tile.render())
        assert "8 from 2 address(es)" in text and "203.0.113.9 (6 in 10 min)" in text and "Scanned 12:00" in text


async def test_dashboard_when_the_log_is_unavailable(app_context, security_root, fake_runner):
    from pyoctopus.core.command_rules import JOURNALCTL_SSH
    from pyoctopus.core.results import Outcome
    (security_root / "var/log/auth.log").unlink()
    fake_runner.script(["journalctl", *JOURNALCTL_SSH], returncode=1, outcome=Outcome.FAILURE)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_security(pilot, app)
        await pilot.press("escape", "1")
        app.query_one(DashboardView).refresh_now()
        tile = app.query_one("#tile-ssh", Static)
        await wait_until(pilot, lambda: "SSH log unavailable" in str(tile.render()))


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_fits_small_and_medium_terminals(app_context, size):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await open_security(pilot, app)
        lines = screen_lines(app)
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)
        text = "\n".join(lines)
        assert "Security" in text and "Severity" in text and "FAIL" in text and HINT in text
        assert "1 failed" in text
        footer = await footer_line(pilot, app)
        assert "/ Filter" in footer and "? Help" in footer and len(footer.rstrip()) <= size[0]
        await pilot.press("enter")
        await wait_for_screen(pilot, app, FindingDetailsScreen)
        assert "Close" in "\n".join(screen_lines(app))                 # the button stays on screen
        await pilot.press("escape")


async def test_help_lists_the_security_keys(app_context):
    section = dict(SHORTCUTS)["Security"]
    assert [key for key, _ in section] == ["/", "Enter", "r"]
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_security(pilot, app)
        await pilot.press("question_mark")
        await wait_for_screen(pilot, app, HelpScreen)
        assert "Security" in "\n".join(screen_lines(app))


async def test_typing_in_the_filter_before_the_first_scan_is_harmless(app_context, monkeypatch):
    started = []
    monkeypatch.setattr(SecurityView, "refresh_now", lambda self: started.append(1))
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("6", "slash", "x")
        assert app.query_one("#sec-filter", Input).value == "x" and rows(app) == [] and started
