"""Firewall Management (module 5), Stage 6.1: the firewall screen. ufw goes to ufw_sim only."""

from contextlib import contextmanager

import pytest
from textual.widgets import Button, DataTable, Input, ListView, Select, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.ui.screens.firewall import HINT, AddRuleDialog, FirewallView
from pyoctopus.ui.widgets.dialogs import ConfirmDialog
from pyoctopus.ui.widgets.help import SHORTCUTS
from tests.ui.test_branding import footer_line, screen_lines
from tests.ui.test_users_view import wait_for_screen, wait_until

SIZE = (140, 50)


async def open_firewall(pilot, app, app_context, sudo=True):
    app_context.set_sudo_cached(sudo)
    await pilot.press("5")
    view = app.query_one(FirewallView)
    await wait_until(pilot, lambda: view.snapshot is not None and not view._refresh_busy)
    return view


def rows(app):
    table = app.query_one("#firewall-table", DataTable)
    return [[str(c) for c in table.get_row_at(i)] for i in range(table.row_count)]


async def select(pilot, app, number):
    table = app.query_one("#firewall-table", DataTable)
    table.focus()
    table.move_cursor(row=[r[0] for r in rows(app)].index(str(number)))
    await pilot.pause()


def dialog_text(app):
    return " ".join(str(w.render()) for w in app.screen.query(Static))


async def test_lists_rules_with_status(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_firewall(pilot, app, app_context)
        table = rows(app)
        assert table[0] == ["1", "22/tcp", "ALLOW IN", "Anywhere", "SSH"]
        assert table[2][:4] == ["3", "3306/tcp", "ALLOW IN", "10.0.0.0/8"] and table[3][4] == "SSH"
        text = "\n".join(screen_lines(app))
        assert "UFW: active" in text and "incoming deny, outgoing allow" in text and "SSH port 22" in text
        assert HINT in text and app.focused is app.query_one("#firewall-table")


async def test_without_sudo_rules_are_not_read_and_a_authenticates(app_context, ufw_sim, fake_runner, monkeypatch):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_firewall(pilot, app, app_context, sudo=False)
        assert "need sudo authentication" in "\n".join(screen_lines(app)) and rows(app) == []
        assert not [c for c in fake_runner.calls if c[0][0] == "ufw"]
        assert "a Sudo" in await footer_line(pilot, app)               # 'a' keeps its app-wide meaning

        @contextmanager
        def fake_suspend():
            yield
        monkeypatch.setattr(app, "suspend", fake_suspend)
        await pilot.press("a")                                         # authenticates, then the rules load
        view = app.query_one(FirewallView)
        await wait_until(pilot, lambda: view.snapshot is not None and view.snapshot.active is True)
        assert rows(app)[0][1] == "22/tcp" and not isinstance(app.screen, AddRuleDialog)


async def test_filter_and_navigation(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_firewall(pilot, app, app_context)
        await pilot.press("slash", *"10.0", "enter")
        assert [r[0] for r in rows(app)] == ["3"] and app.focused is app.query_one("#firewall-table")
        await pilot.press("escape")
        assert app.focused is app.query_one("#nav", ListView)
        await pilot.press("5", "6")
        assert app.current_module == "security"


async def test_add_rule_flow_with_the_keyboard(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_firewall(pilot, app, app_context)
        await pilot.press("a")
        dialog = await wait_for_screen(pilot, app, AddRuleDialog)
        assert app.focused is dialog.query_one("#rule-port")
        await pilot.press(*"443")
        dialog.query_one("#rule-source", Input).value = "203.0.113.0/24"
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert ("Command: sudo -n -- ufw allow from 203.0.113.0/24 to any port 443 proto tcp" in dialog_text(app))
        assert app.focused.id == "cancel"
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._busy and ufw_sim["changes"])
        assert ufw_sim["changes"] == [("allow", "from", "203.0.113.0/24", "to", "any", "port", "443", "proto", "tcp")]
        await wait_until(pilot, lambda: any(r[1] == "443/tcp" for r in rows(app)))
        assert app_context.audit.recent(1)[0]["action"] == "firewall.rule_add"


async def test_add_rule_validation_and_duplicate(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_firewall(pilot, app, app_context)
        await pilot.press("a")
        dialog = await wait_for_screen(pilot, app, AddRuleDialog)
        for port, source, reason in (("99999", "", "Invalid port"), ("22", "not-an-ip", "Invalid IP"),
                                     ("22", "0.0.0.0/0", "anywhere")):
            dialog.query_one("#rule-port", Input).value = port
            dialog.query_one("#rule-source", Input).value = source
            await pilot.press("enter")
            assert isinstance(app.screen, AddRuleDialog) and reason in str(dialog.query_one("#rule-error").render())
        dialog.query_one("#rule-port", Input).value = "80"
        dialog.query_one("#rule-source", Input).value = ""
        await pilot.press("enter")
        await wait_until(pilot, lambda: isinstance(app.screen, AddRuleDialog)
                         and "already exists" in str(app.screen.query_one("#rule-error").render()))
        assert app.screen.query_one("#rule-port", Input).value == "80" and ufw_sim["changes"] == []


async def test_deny_on_the_ssh_port_is_high_risk(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_firewall(pilot, app, app_context)
        await pilot.press("a")
        dialog = await wait_for_screen(pilot, app, AddRuleDialog)
        dialog.query_one("#rule-action", Select).value = "deny"
        dialog.query_one("#rule-port", Input).value = "22"
        dialog.query_one("#rule-source", Input).value = "198.51.100.0/24"
        await pilot.click("#next")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "HIGH RISK" in dialog_text(app) and "first matching rule" in dialog_text(app)


async def test_delete_flow_and_last_ssh_rule_protection(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_firewall(pilot, app, app_context)
        await select(pilot, app, 1)
        await pilot.press("d")
        await wait_until(pilot, lambda: any("last rule allowing SSH over IPv4" in n.message
                                            for n in app._notifications))
        assert len(app.screen_stack) == 1
        await select(pilot, app, 2)
        await pilot.press("d")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "Delete rule 2: 80/tcp ALLOW IN Anywhere?" in dialog_text(app)
        assert "ufw --force delete 2" in dialog_text(app)
        await pilot.press("left", "enter")
        await wait_until(pilot, lambda: not view._busy and ufw_sim["changes"])
        assert ufw_sim["changes"] == [("--force", "delete", "2")]


async def test_toggle_off_and_on_with_ssh_warning(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_firewall(pilot, app, app_context)
        await pilot.press("t")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "ufw disable" in dialog_text(app) and "stops filtering" in dialog_text(app)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._busy and ufw_sim["active"] is False)
        await wait_until(pilot, lambda: "UFW: inactive" in "\n".join(screen_lines(app)))
        assert [r[0] for r in rows(app)] == ["-", "-", "-"]              # saved rules, unnumbered
        ufw_sim["rules"] = [r for r in ufw_sim["rules"] if r["to"] != "22/tcp"]
        await pilot.press("t")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "HIGH RISK" in dialog_text(app) and "ufw --force enable" in dialog_text(app)
        await pilot.press("n")
        await pilot.pause()
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"]) == ("firewall.enable", "cancelled") and ufw_sim["active"] is False


async def test_delete_needs_an_active_firewall_and_a_selection(app_context, ufw_sim):
    ufw_sim["active"] = False
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_firewall(pilot, app, app_context)
        app.query_one("#firewall-table").focus()
        await pilot.press("d")
        await pilot.pause()
        assert any("enable it first" in n.message for n in app._notifications)
        await pilot.press("slash", *"nothing-matches", "enter", "d")
        await pilot.pause()
        assert any("Select a rule" in n.message for n in app._notifications)


async def test_changes_need_sudo(app_context, ufw_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_firewall(pilot, app, app_context, sudo=False)
        app.query_one("#firewall-table").focus()
        await pilot.press("d", "t")
        await pilot.pause()
        assert sum("needs sudo authentication" in n.message for n in app._notifications) == 2
        assert ufw_sim["changes"] == []


async def test_failure_busy_crash_and_audit_error(app_context, ufw_sim, monkeypatch):
    from pyoctopus.core.errors import DatabaseError
    ufw_sim["fail"]["add"] = (1, "ERROR: Could not update running firewall")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_firewall(pilot, app, app_context)
        await pilot.press("a")
        dialog = await wait_for_screen(pilot, app, AddRuleDialog)
        dialog.query_one("#rule-port", Input).value = "8080"
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: any("Nothing was retried" in n.message for n in app._notifications))
        view._busy = True
        await pilot.press("t")
        await pilot.pause()
        assert any("already in progress" in n.message for n in app._notifications)
        view._busy = False
        monkeypatch.setattr(app_context.firewall_admin, "plan_toggle", lambda: 1 / 0)
        await pilot.press("t")
        await wait_until(pilot, lambda: any("stopped unexpectedly" in n.message for n in app._notifications))
        monkeypatch.setattr(app_context.firewall_admin, "record_cancelled",
                            lambda plan: (_ for _ in ()).throw(DatabaseError("disk full")))
        app.query_one("#firewall-table").focus()
        await select(pilot, app, 2)
        await pilot.press("d")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await pilot.pause()
        assert any("could not be audited" in n.message for n in app._notifications)


async def test_verification_warning_refresh_error_and_cancel(app_context, ufw_sim, monkeypatch):
    ufw_sim["no_effect"] = {"disable"}
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_firewall(pilot, app, app_context)
        await pilot.press("t")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: any("did not take effect" in n.message for n in app._notifications))
        await pilot.press("a")
        await wait_for_screen(pilot, app, AddRuleDialog)
        await pilot.click("#cancel")
        await pilot.pause()
        assert len(app.screen_stack) == 1
        monkeypatch.setattr(view, "collect", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        await pilot.press("r")
        await wait_until(pilot, lambda: "refresh failed" in "\n".join(screen_lines(app)))


async def test_help_documents_the_firewall_keys():
    documented = [keys for section, entries in SHORTCUTS if section == "Firewall" for keys, _ in entries]
    assert documented == ["/", "a", "d", "t", "r"]


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_layout_fits_the_terminal(app_context, ufw_sim, size):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await open_firewall(pilot, app, app_context)
        assert HINT in "\n".join(screen_lines(app)) and "q Quit" in await footer_line(pilot, app)
        await pilot.press("a")
        await wait_for_screen(pilot, app, AddRuleDialog)
        await pilot.pause(0.1)
        text = "\n".join(screen_lines(app))
        assert "Next" in text and "Cancel" in text and "Source address" in text
        await pilot.press("escape")
        await pilot.pause()
        ufw_sim["rules"] = [r for r in ufw_sim["rules"] if r["to"] != "22/tcp"]
        ufw_sim["active"] = False
        await pilot.press("t")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.pause(0.1)
        lines = screen_lines(app)
        text = "\n".join(lines)
        assert "Confirm" in text and "Cancel" in text and "ufw --force enable" in text and "HIGH RISK" in text
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)
        await pilot.click(app.screen.query_one("#cancel", Button))
        await pilot.pause()
        assert app_context.audit.recent(1)[0]["outcome"] == "cancelled"
