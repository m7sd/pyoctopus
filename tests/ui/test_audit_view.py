"""Audit & Reporting (module 7), Stage 8.1: the audit trail screen and report export.

The audit trail is the test database; reports are written only under tmp_path (the reports directory,
or the fake home and /tmp of app_context)."""

import json
import os

import pytest
from textual.widgets import DataTable, Input, ListView, Select, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.core.errors import DatabaseError
from pyoctopus.core.results import Outcome
from pyoctopus.db.repositories import FirewallActionRepository, UserActivityRepository
from pyoctopus.services.reporting import ExportError
from pyoctopus.ui.screens.audit import FILTER_HELP, HINT, AuditDetailsScreen, AuditView, ExportDialog
from pyoctopus.ui.widgets.help import SHORTCUTS, HelpScreen
from tests.ui.test_branding import footer_line, screen_lines
from tests.ui.test_users_view import wait_for_screen, wait_until

SIZE = (140, 50)


@pytest.fixture
def seeded(app_context):
    audit, db = app_context.audit, app_context.db
    with audit.record(module="users", action="user.create", target="alice",
                      command=["sudo", "-n", "--", "useradd", "alice"], privileged=True,
                      details={"shell": "/bin/bash"}) as e:
        UserActivityRepository(db).add(audit_id=e.id, username="alice", operation="create")
        e.finish_outcome(Outcome.SUCCESS)
    with audit.record(module="firewall", action="firewall.block_ip", target="deny from 203.0.113.9",
                      command=["sudo", "-n", "--", "ufw", "prepend", "deny", "from", "203.0.113.9"],
                      privileged=True,
                      details={"before": {"active": True, "rules": ["22/tcp ALLOW IN Anywhere"]}}) as e:
        FirewallActionRepository(db).add(audit_id=e.id, operation="deny", direction="in", protocol="any",
                                         source="203.0.113.9", rule_text="deny from 203.0.113.9")
        e.finish_outcome(Outcome.SUCCESS)
    with audit.record(module="services", action="service.stop", target="ssh.service", privileged=True) as e:
        e.finish_outcome(Outcome.DENIED, "Refused: ssh.service is protected")
    audit.record_cancelled(module="users", action="user.delete", target="bob")
    return app_context


async def open_audit(pilot, app):
    await pilot.press("7")
    view = app.query_one(AuditView)
    await wait_until(pilot, lambda: view.page is not None and not view._refresh_busy)
    return view


def rows(app):
    table = app.query_one("#audit-table", DataTable)
    return [[str(c) for c in table.get_row_at(i)] for i in range(table.row_count)]


def summary(app):
    return str(app.query_one("#audit-summary", Static).render())


def messages(app):
    return [n.message for n in app._notifications]


async def test_lists_the_trail_newest_first(seeded):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE) as pilot:
        await open_audit(pilot, app)
        assert [r[2] for r in rows(app)] == ["user.delete", "service.stop", "firewall.block_ip", "user.create"]
        assert rows(app)[1][1:] == ["services", "service.stop", "ssh.service", "denied"]
        text = summary(app)
        assert "4 entries · 2 success · 1 denied · 0 failed · 1 cancelled · 0 error" in text
        assert "No filter" in text
        screen = "\n".join(screen_lines(app))
        assert "Audit & Reporting" in screen and HINT in screen and "Not yet implemented" not in screen
        assert app.focused is app.query_one("#audit-table")


async def test_filter_tokens_and_navigation(seeded):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_audit(pilot, app)
        await pilot.press("slash", *"module:users")
        assert app.focused is app.query_one("#audit-filter", Input)
        await wait_until(pilot, lambda: [r[2] for r in rows(app)] == ["user.delete", "user.create"]
                         and not view._refresh_busy)
        assert "2 entries of 4" in summary(app) and "Filter: module:users" in summary(app)
        await pilot.press("enter")
        assert app.focused is app.query_one("#audit-table")
        app.query_one("#audit-filter", Input).value = "203.0.113.9"           # the linked firewall row
        await wait_until(pilot, lambda: [r[2] for r in rows(app)] == ["firewall.block_ip"])
        app.query_one("#audit-filter", Input).value = "outcome:nope"
        await wait_until(pilot, lambda: "Filter: Unknown outcome 'nope'" in summary(app))
        assert [r[2] for r in rows(app)] == ["firewall.block_ip"]               # the last good result stays
        await pilot.press("slash", "escape")
        assert app.focused is app.query_one("#audit-table")
        await pilot.press("escape")
        assert app.focused is app.query_one("#nav", ListView)
        await pilot.press("7", "6")
        assert app.current_module == "security"


async def test_details_show_the_full_record_and_linked_rows(seeded):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE) as pilot:
        await open_audit(pilot, app)
        table = app.query_one("#audit-table", DataTable)
        table.move_cursor(row=2)
        await pilot.press("enter")
        dialog = await wait_for_screen(pilot, app, AuditDetailsScreen)
        text = str(dialog.query_one("#audit-details-text", Static).render())
        for expected in ("Actor: tester", "Privilege: root via sudo", "Module: firewall", "Action: firewall.block_ip",
                         "Outcome: success", "Command: sudo -n -- ufw prepend deny from 203.0.113.9",
                         '"active": true', "22/tcp ALLOW IN Anywhere", "Firewall actions",
                         "ufw: deny from 203.0.113.9, operation deny, direction in, protocol any, source 203.0.113.9",
                         " UTC)"):
            assert expected in text, expected
        await pilot.press("escape")
        await wait_until(pilot, lambda: not isinstance(app.screen, AuditDetailsScreen))
        table.move_cursor(row=3)
        await pilot.press("enter")
        dialog = await wait_for_screen(pilot, app, AuditDetailsScreen)
        text = str(dialog.query_one("#audit-details-text", Static).render())
        assert "User activity" in text and "create alice" in text and '"shell": "/bin/bash"' in text
        await pilot.press("enter")                                             # the Close button
        await wait_until(pilot, lambda: not isinstance(app.screen, AuditDetailsScreen))
        table.move_cursor(row=0)                                               # cancelled: no command or details
        await pilot.press("enter")
        dialog = await wait_for_screen(pilot, app, AuditDetailsScreen)
        text = str(dialog.query_one("#audit-details-text", Static).render())
        assert "Command: -" in text and "Privilege: unprivileged" in text and "Return code: -" in text


async def test_export_markdown_report(seeded, tmp_path):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_audit(pilot, app)
        await pilot.press("e")
        dialog = await wait_for_screen(pilot, app, ExportDialog)
        path_input = dialog.query_one("#export-path", Input)
        reports = str(tmp_path / "data" / "reports")
        assert path_input.value.startswith(reports + "/pyoctopus-report-") and path_input.value.endswith(".json")
        assert app.focused is path_input and "4 entries (no filter)" in str(dialog.query_one("#export-scope").render())
        dialog.query_one("#export-format", Select).value = "md"
        await pilot.pause()
        assert path_input.value.endswith(".md")
        await pilot.press("enter")
        await wait_until(pilot, lambda: any("Markdown report saved to" in m for m in messages(app)))
        saved = next(m for m in messages(app) if "report saved to" in m).split(" saved to ")[1].split(" (")[0]
        assert saved.startswith(os.path.realpath(reports)) and "(4 entries, SHA-256" in messages(app)[-1]
        text = open(saved).read()
        assert text.startswith("# PyOctopus audit and activity report") and "firewall.block_ip" in text
        await wait_until(pilot, lambda: rows(app)[0][2] == "audit.export" and not view._refresh_busy)
        assert rows(app)[0][4] == "success"


async def test_export_uses_the_current_filter(seeded, tmp_path):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_audit(pilot, app)
        app.query_one("#audit-filter", Input).value = "module:users"
        await wait_until(pilot, lambda: len(rows(app)) == 2 and not view._refresh_busy)
        await pilot.press("e")
        dialog = await wait_for_screen(pilot, app, ExportDialog)
        assert "2 entries matching 'module:users'" in str(dialog.query_one("#export-scope").render())
        dialog.query_one("#export-path", Input).value = "~/users"
        await pilot.press("enter")
        await wait_until(pilot, lambda: any("JSON report saved to" in m for m in messages(app)))
        data = json.loads((tmp_path / "home" / "users.json").read_text())
        assert [e["action"] for e in data["audit_entries"]] == ["user.delete", "user.create"]
        assert data["filter"]["module"] == "users"


async def test_export_path_errors_stay_in_the_dialog(seeded, tmp_path):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE) as pilot:
        await open_audit(pilot, app)
        await pilot.press("e")
        dialog = await wait_for_screen(pilot, app, ExportDialog)
        (tmp_path / "home" / "taken.json").write_text("keep")
        for path, reason in (("/etc/pyoctopus.json", "only be saved under"), ("../up.json", "'..' is not allowed"),
                             ("~/taken.json", "already exists"), ("x.csv", "must end in .json"), ("", "Enter a file")):
            dialog.query_one("#export-path", Input).value = path
            dialog.query_one("#export-path", Input).focus()
            await pilot.press("enter")
            assert isinstance(app.screen, ExportDialog) and reason in str(dialog.query_one("#export-error").render())
        dialog.query_one("#export-path", Input).value = "~/fine.json"
        await pilot.click("#export")                                           # the button also submits
        await wait_until(pilot, lambda: not isinstance(app.screen, ExportDialog))
        await wait_until(pilot, lambda: (tmp_path / "home" / "fine.json").exists())
        await pilot.press("e")
        await wait_for_screen(pilot, app, ExportDialog)
        await pilot.press("escape")
        await wait_until(pilot, lambda: not isinstance(app.screen, ExportDialog))
        assert [e["action"] for e in seeded.audit.recent()].count("audit.export") == 1
        assert (tmp_path / "home" / "taken.json").read_text() == "keep"
        await pilot.press("e")
        await wait_for_screen(pilot, app, ExportDialog)
        await pilot.click("#cancel")
        await wait_until(pilot, lambda: not isinstance(app.screen, ExportDialog))


@pytest.mark.parametrize("error, shown", [
    (ExportError("Could not write /x: disk full"), "Could not write /x: disk full"),
    (DatabaseError("database is locked"), "database is locked"),
    (RuntimeError("boom"), "The export stopped unexpectedly: boom"),
])
async def test_export_failures_are_reported(seeded, monkeypatch, error, shown):
    def broken(*args):
        raise error
    monkeypatch.setattr(seeded.reporting, "export", broken)
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_audit(pilot, app)
        await pilot.press("e")
        await wait_for_screen(pilot, app, ExportDialog)
        await pilot.press("enter")
        await wait_until(pilot, lambda: shown in messages(app))
        assert not view._exporting
        assert [n.title for n in app._notifications if n.message == shown] == ["Export failed"]


async def test_export_guards(seeded):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_audit(pilot, app)
        view._exporting = True
        await pilot.press("e")
        await wait_until(pilot, lambda: "An export is already running." in messages(app))
        view._exporting = False
        view.page = None
        await pilot.press("e")
        await wait_until(pilot, lambda: "The audit log has not been read yet." in messages(app))
        assert not isinstance(app.screen, ExportDialog)


async def test_refresh_picks_up_new_entries(seeded):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_audit(pilot, app)
        seeded.audit.record_cancelled(module="firewall", action="firewall.enable", target="ufw")
        await pilot.press("r")
        await wait_until(pilot, lambda: rows(app)[0][2] == "firewall.enable" and not view._refresh_busy)
        assert "5 entries" in summary(app)


async def test_text_typed_during_a_read_is_read_again(seeded):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_audit(pilot, app)
        app.query_one("#audit-filter", Input).value = "alice"
        await wait_until(pilot, lambda: not view._refresh_busy)
        runs = view.refresh_runs
        view.apply(("an older text", view.page))                       # a result for text no longer typed
        assert view.refresh_runs == runs + 1
        await wait_until(pilot, lambda: [r[2] for r in rows(app)] == ["user.create"] and not view._refresh_busy)


async def test_unreadable_audit_log(seeded, monkeypatch):
    def broken(*args, **kwargs):
        raise DatabaseError("disk I/O error")
    monkeypatch.setattr(seeded.reporting, "page", broken)
    app = PyOctopusApp(seeded)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("7")
        await wait_until(pilot, lambda: "audit log unavailable (DatabaseError: disk I/O error)" in summary(app))


async def test_long_trails_say_they_are_truncated(app_context, monkeypatch):
    for n in range(5):
        app_context.audit.record_cancelled(module="firewall", action="firewall.enable", target=f"t{n}")
    original = app_context.reporting.page
    monkeypatch.setattr(app_context.reporting, "page", lambda flt, limit=3: original(flt, limit))
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_audit(pilot, app)
        assert len(rows(app)) == 3 and "showing the newest 3 (exports include all)" in summary(app)
        assert "5 entries · 0 success" in summary(app)


async def test_one_entry_is_singular(app_context):
    app_context.audit.record_cancelled(module="firewall", action="firewall.enable", target="ufw")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_audit(pilot, app)
        assert summary(app).startswith("1 entry · ")


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_fits_small_and_medium_terminals(seeded, size):
    app = PyOctopusApp(seeded)
    async with app.run_test(size=size) as pilot:
        await open_audit(pilot, app)
        lines = screen_lines(app)
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)
        text = "\n".join(lines)
        assert "Audit & Reporting" in text and HINT in text and "Time" in text and "4 entries" in text
        footer = await footer_line(pilot, app)
        assert "/ Filter" in footer and "? Help" in footer and len(footer.rstrip()) <= size[0]
        await pilot.press("e")
        await wait_for_screen(pilot, app, ExportDialog)
        text = "\n".join(screen_lines(app))
        assert "Export a report" in text and "Export" in text and "Cancel" in text and "Format" in text
        await pilot.press("escape")
        await wait_until(pilot, lambda: not isinstance(app.screen, ExportDialog))
        await pilot.press("enter")
        await wait_for_screen(pilot, app, AuditDetailsScreen)
        assert "Close" in "\n".join(screen_lines(app))


async def test_help_lists_the_audit_keys(app_context):
    section = dict(SHORTCUTS)["Audit & Reporting"]
    assert [key for key, _ in section] == ["/", "Enter", "e", "r"] and "module:" in section[0][1]
    assert "module:users" in FILTER_HELP
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_audit(pilot, app)
        await pilot.press("question_mark")
        await wait_for_screen(pilot, app, HelpScreen)
