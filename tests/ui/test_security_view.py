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
        assert severities == sorted(severities, key=["FAIL", "WARN", "INFO", "PASS"].index) and len(table) == 24
        text = "\n".join(screen_lines(app))
        assert "15 passed · 5 warnings · 1 failed · 3 info · scanned 2026-11-18 12:00:00 (no sudo)" in text
        assert "sudo is not authenticated" in text and HINT in text
        assert app.focused is app.query_one("#security-table")
        (entry,) = scans(app_context)
        assert entry["outcome"] == "success" and entry["message"] == "15 passed · 5 warnings · 1 failed"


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
        assert "PyOctopus does not apply the remediation" in text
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
    assert [key for key, _ in section] == ["/", "Enter", "b", "r"]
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


# ---- Stage 7.2: blocking an offending address with 'b' (ufw goes to ufw_sim only)

from pyoctopus.core.errors import DatabaseError  # noqa: E402
from pyoctopus.ui.screens.security import BLOCK_SUDO  # noqa: E402
from pyoctopus.ui.widgets.dialogs import ConfirmDialog, InputDialog  # noqa: E402


def dialog_text(app):
    return " ".join(str(w.render()) for w in app.screen.query(Static))


def messages(app):
    return [n.message for n in app._notifications]


async def open_with_sudo(pilot, app, app_context):
    app_context.set_sudo_cached(True)
    return await open_security(pilot, app)


async def select_finding(pilot, app, finding_id):
    table = app.query_one("#security-table", DataTable)
    table.focus()
    table.move_cursor(row=table.get_row_index(finding_id))
    await pilot.pause()


def blocks(app_context):
    return [e for e in app_context.audit.recent(module="firewall") if e["action"] == "firewall.block_ip"]


async def test_b_before_sudo_explains_and_does_nothing(app_context, ufw_sim, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_security(pilot, app)
        await select_finding(pilot, app, "ssh.brute_force")
        await pilot.press("b")
        await wait_until(pilot, lambda: BLOCK_SUDO in messages(app))
        assert not isinstance(app.screen, (InputDialog, ConfirmDialog)) and ufw_sim["changes"] == []
        assert not [c for c in fake_runner.calls if c[0][0] == "ufw"] and blocks(app_context) == []
        assert "b block IP" in "\n".join(screen_lines(app))


async def test_block_the_brute_force_source(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.brute_force")
        await pilot.press("b")                                         # one offender: straight to the plan
        await wait_for_screen(pilot, app, ConfirmDialog)
        text = dialog_text(app)
        assert "Block 203.0.113.9?" in text and "The firewall is active." in text
        assert "Command: sudo -n -- ufw prepend deny from 203.0.113.9" in text and "first among the IPv4" in text
        assert app.focused.id == "cancel" and ufw_sim["changes"] == []
        scans_before = len(scans(app_context))
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._busy and ufw_sim["changes"])
        assert ufw_sim["changes"] == [("prepend", "deny", "from", "203.0.113.9")]
        await wait_until(pilot, lambda: any("firewall.block_ip deny from 203.0.113.9: done." in m
                                            for m in messages(app)))
        await wait_until(pilot, lambda: len(scans(app_context)) == scans_before + 1 and not view._refresh_busy)
        (entry,) = blocks(app_context)
        assert entry["outcome"] == "success" and entry["target"] == "deny from 203.0.113.9"
        assert app_context.firewall_admin.snapshot().rules[0].text == "Anywhere DENY IN 203.0.113.9"
        await pilot.press("b")                                         # again: refused as a duplicate
        await wait_until(pilot, lambda: any("already blocked" in m for m in messages(app)))
        assert len(ufw_sim["changes"]) == 1


async def test_cancelling_a_block_is_audited(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.brute_force")
        await pilot.press("b")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await wait_until(pilot, lambda: not view._busy)
        (entry,) = blocks(app_context)
        assert entry["outcome"] == "cancelled" and ufw_sim["changes"] == []
        assert "Blocking 203.0.113.9 cancelled; nothing was run." in messages(app)


async def test_cancel_audit_failure_is_reported(app_context, ufw_sim, monkeypatch):
    def broken(plan):
        raise DatabaseError("database is locked")
    monkeypatch.setattr(app_context.firewall_admin, "record_cancelled", broken)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.brute_force")
        await pilot.press("b")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await wait_until(pilot, lambda: any("could not be audited: database is locked" in m for m in messages(app)))


async def test_several_offenders_prefill_the_prompt(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.failed_logins")           # 203.0.113.9 and 198.51.100.7
        await pilot.press("b")
        dialog = await wait_for_screen(pilot, app, InputDialog)
        value = dialog.query_one("#value", Input)
        assert value.value == "203.0.113.9" and "203.0.113.9, 198.51.100.7" in dialog_text(app)
        value.value = "198.51.100.7"
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "ufw prepend deny from 198.51.100.7" in dialog_text(app)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._busy and ufw_sim["changes"])
        assert ufw_sim["changes"] == [("prepend", "deny", "from", "198.51.100.7")]


async def test_a_row_without_offenders_asks_for_an_address(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "kernel.net.ipv4.ip_forward")
        await pilot.press("b")
        dialog = await wait_for_screen(pilot, app, InputDialog)
        assert dialog.query_one("#value", Input).value == "" and "Address to block" in dialog_text(app)
        for bad, reason in (("10.0.0.0/8", "is a network"), ("127.0.0.1", "loopback"), ("nope", "Invalid IP")):
            dialog.query_one("#value", Input).value = bad
            await pilot.press("enter")
            assert isinstance(app.screen, InputDialog) and reason in str(dialog.query_one("#error").render())
        await pilot.press("escape")                                      # closed: nothing planned or audited
        await wait_until(pilot, lambda: not isinstance(app.screen, InputDialog))
        assert ufw_sim["changes"] == [] and blocks(app_context) == []


async def test_an_empty_table_asks_for_an_address(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_with_sudo(pilot, app, app_context)
        app.query_one("#sec-filter", Input).value = "no such finding"
        await pilot.pause()
        app.query_one("#security-table", DataTable).focus()
        await pilot.press("b")
        dialog = await wait_for_screen(pilot, app, InputDialog)
        dialog.query_one("#value", Input).value = "2001:DB8::7"
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "ufw prepend deny from 2001:db8::7" in dialog_text(app)          # canonical form


async def test_own_ssh_connection_is_refused(app_context, ufw_sim):
    app_context.firewall_admin.ssh_clients = lambda: ("203.0.113.9",)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.brute_force")
        await pilot.press("b")
        await wait_until(pilot, lambda: any("your own SSH connection" in m for m in messages(app)))
        assert not view._busy and not isinstance(app.screen, ConfirmDialog) and ufw_sim["changes"] == []


async def test_logged_in_user_makes_the_dialog_a_warning(app_context, ufw_sim):
    app_context.firewall_admin.logged_in_from = lambda address: ("alice",)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.brute_force")
        await pilot.press("b")
        dialog = await wait_for_screen(pilot, app, ConfirmDialog)
        assert "Logged in from 203.0.113.9 now: alice" in dialog_text(app)
        assert dialog.query_one("#confirm").variant == "error"


async def test_failed_and_unverified_blocks(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.brute_force")
        ufw_sim["fail"]["prepend"] = (1, "ERROR: Could not update running firewall")
        scans_before = len(scans(app_context))
        await pilot.press("b")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: any("Could not update running firewall" in m for m in messages(app)))
        assert not view._busy and len(scans(app_context)) == scans_before        # nothing changed: no re-scan
        ufw_sim["fail"] = {}
        ufw_sim["no_effect"] = {"prepend"}
        await pilot.press("b")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: any("did not take effect" in m for m in messages(app)))
        assert [n.title for n in app._notifications if "did not take effect" in n.message] == ["Done, with warnings"]


async def test_busy_and_crashing_block(app_context, ufw_sim, monkeypatch):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.brute_force")
        view._busy = True
        await pilot.press("b")
        await wait_until(pilot, lambda: "A block is already in progress." in messages(app))
        view._busy = False

        def crash(address):
            raise RuntimeError("worker died")
        monkeypatch.setattr(app_context.firewall_admin, "plan_block_ip", crash)
        await pilot.press("b")
        await wait_until(pilot, lambda: any("Blocking stopped unexpectedly: worker died" in m for m in messages(app)))
        assert not view._busy and ufw_sim["changes"] == []


async def test_details_list_the_source_addresses(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_security(pilot, app)
        await select_finding(pilot, app, "ssh.failed_logins")
        await pilot.press("enter")
        dialog = await wait_for_screen(pilot, app, FindingDetailsScreen)
        text = str(dialog.query_one("#sec-details-text", Static).render())
        assert "Source addresses: 203.0.113.9, 198.51.100.7" in text and "press 'b' to block" in text


async def test_details_cap_a_long_address_list(app_context, security_root):
    from tests.conftest import SECURITY_NOW, make_security_root
    import datetime as dt
    lines = [f"{(SECURITY_NOW - dt.timedelta(minutes=5)).isoformat()} h sshd[1]: Failed password for root from "
             f"192.0.2.{i} port {i} ssh2" for i in range(1, 13)]
    make_security_root(security_root, **{"var/log/auth.log": "\n".join(lines)})
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.failed_logins")
        await pilot.press("enter")
        dialog = await wait_for_screen(pilot, app, FindingDetailsScreen)
        assert "(+2 more)" in str(dialog.query_one("#sec-details-text", Static).render())
        await pilot.press("escape")
        await wait_until(pilot, lambda: not isinstance(app.screen, FindingDetailsScreen))
        await pilot.press("b")
        await wait_for_screen(pilot, app, InputDialog)
        assert "(+6 more)" in dialog_text(app)


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_block_dialogs_fit(app_context, ufw_sim, size):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await open_with_sudo(pilot, app, app_context)
        assert HINT in "\n".join(screen_lines(app)) and len(HINT) < 50
        await select_finding(pilot, app, "ssh.failed_logins")
        await pilot.press("b")
        await wait_for_screen(pilot, app, InputDialog)
        lines = screen_lines(app)
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)
        assert "OK" in "\n".join(lines) and "Cancel" in "\n".join(lines)
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        text = "\n".join(screen_lines(app))
        assert "ufw prepend deny from 203.0.113.9" in text and "Block" in text and "Cancel" in text
        await pilot.press("n")


async def test_an_ordinary_block_is_not_styled_as_dangerous(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_with_sudo(pilot, app, app_context)
        await select_finding(pilot, app, "ssh.brute_force")
        await pilot.press("b")
        dialog = await wait_for_screen(pilot, app, ConfirmDialog)
        assert dialog.query_one("#confirm").variant == "primary"


# ---------------------------------------------------------------- local login failures: no address to block

from pyoctopus.ui.screens.security import NOT_BLOCKABLE  # noqa: E402
from tests.conftest import make_security_root  # noqa: E402
from tests.unit.test_local_auth import failed_su, pam  # noqa: E402


def local_guessing(security_root):
    """test1 tries msd's password six times with su within six minutes."""
    lines = [line for i in range(6) for line in (pam(8 - i), failed_su(8 - i - 0.03))]
    make_security_root(security_root, **{"var/log/auth.log": "\n".join(lines) + "\n"})


async def test_local_failures_are_listed_with_details(app_context, security_root):
    local_guessing(security_root)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_security(pilot, app)
        local = {r[2]: r for r in rows(app) if r[1] == "Local"}
        assert local["Repeated local failures (24 h)"][0] == "WARN"
        assert local["Repeated local failures (24 h)"][3] == "test1 (6 in 10 min)"
        assert local["Failed local logins (24 h)"][:1] + local["Failed local logins (24 h)"][3:] == [
            "INFO", "6 by 1 user(s): test1 -> msd (6)"]
        await pilot.press("slash", *"local", "enter")
        assert {r[1] for r in rows(app)} == {"Local"} and len(rows(app)) == 2
        await select_finding(pilot, app, "local.repeated_failures")
        await pilot.press("enter")
        await wait_for_screen(pilot, app, FindingDetailsScreen)
        text = str(app.screen.query_one("#sec-details-text", Static).render())
        assert "Check what test1 is doing" in text and "'b' (block IP) does not apply" in text
        assert "Source addresses" not in text                    # no 'press b' hint for local findings


@pytest.mark.parametrize("sudo", [False, True])
async def test_b_on_a_local_finding_explains_and_does_nothing(app_context, ufw_sim, fake_runner, security_root,
                                                              sudo):
    local_guessing(security_root)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await (open_with_sudo(pilot, app, app_context) if sudo else open_security(pilot, app))
        for finding_id in ("local.repeated_failures", "local.failed_logins"):
            await select_finding(pilot, app, finding_id)
            await pilot.press("b")
            await wait_until(pilot, lambda: messages(app).count(NOT_BLOCKABLE) == (
                1 if finding_id == "local.repeated_failures" else 2))
            assert not isinstance(app.screen, (InputDialog, ConfirmDialog))
        assert BLOCK_SUDO not in messages(app)                   # refused before the sudo check
        assert ufw_sim["changes"] == [] and blocks(app_context) == []
        assert not [c for c in fake_runner.calls if c[0][0] == "ufw" and c[0][1] != "status"]
        await select_finding(pilot, app, "ssh.brute_force")      # other findings behave as before: with no
        await pilot.press("b")                                   # offender here, 'b' asks for an address
        if sudo:
            await wait_for_screen(pilot, app, InputDialog)
        else:
            await wait_until(pilot, lambda: BLOCK_SUDO in messages(app))


def test_help_explains_local_findings():
    (entry,) = [text for key, text in dict(SHORTCUTS)["Security"] if key == "b"]
    assert "Not for Local findings" in entry and "'l'" in entry
