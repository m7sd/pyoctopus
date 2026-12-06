"""Service Management (module 4), Stage 5.1: the services screen. systemctl goes to systemd_sim only."""

import pytest
from textual.widgets import Button, DataTable, Input, ListView, OptionList, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.ui.screens.services import HINT, LifecycleDialog, ServiceDetailsScreen, ServicesView
from pyoctopus.ui.widgets.dialogs import ConfirmDialog
from pyoctopus.ui.widgets.help import SHORTCUTS
from tests.ui.test_branding import footer_line, screen_lines
from tests.ui.test_keyboard import focus_is_inside
from tests.ui.test_users_view import wait_for_screen, wait_until

SIZE = (140, 50)


async def open_services(pilot, app, app_context, sudo=True):
    app_context.set_sudo_cached(sudo)
    await pilot.press("4")
    view = app.query_one(ServicesView)
    await wait_until(pilot, lambda: view.listing is not None and not view._refresh_busy)
    return view


def rows(app):
    table = app.query_one("#services-table", DataTable)
    return {str(table.get_row_at(i)[0]): [str(c) for c in table.get_row_at(i)] for i in range(table.row_count)}


async def select(pilot, app, unit):
    table = app.query_one("#services-table", DataTable)
    table.focus()
    table.move_cursor(row=list(rows(app)).index(unit))
    await pilot.pause()


def dialog_text(app):
    return " ".join(str(w.render()) for w in app.screen.query(Static))


async def test_lists_services_with_states(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_services(pilot, app, app_context)
        table = rows(app)
        assert table["cron.service"][:5] == ["cron.service", "loaded", "active", "running", "enabled"]
        assert table["apache2.service"][2] == "failed" and table["backup.service"][1] == "not-loaded"
        assert table["systemd-journald.service"][4] == "static" and "masked.service" in table
        text = "\n".join(screen_lines(app))
        assert "11 services · 4 active · 1 failed" in text and HINT in text
        assert focus_is_inside(app, "services")
        assert app.focused is app.query_one("#services-table")           # not the filter (number keys)


async def test_filter_and_keyboard_navigation(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_services(pilot, app, app_context)
        await pilot.press("slash", *"failed")
        assert list(rows(app)) == ["apache2.service"]
        await pilot.press("enter")
        assert app.focused is app.query_one("#services-table")
        await pilot.press("slash")
        app.query_one("#svc-filter", Input).value = "web server"
        await pilot.pause()
        assert list(rows(app)) == ["nginx.service"]
        await pilot.press("escape", "escape")
        assert app.focused is app.query_one("#nav", ListView)
        await pilot.press("5", "4", "3")                                 # number keys still switch modules
        assert app.current_module == "users"


async def test_state_tokens_in_the_filter(app_context, systemd_sim):
    from pyoctopus.ui.screens.services import FILTER_HELP
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_services(pilot, app, app_context)
        filter_input = app.query_one("#svc-filter", Input)
        assert filter_input.placeholder == FILTER_HELP
        await pilot.press("slash", *"active:failed")
        assert list(rows(app)) == ["apache2.service"]
        for query, expected in (
            ("boot:disabled active:inactive", ["backup.service", "locked.service", "nginx.service"]),
            ("web active:inactive", ["nginx.service"]),
            ("web active:active", []),
            ("load:masked", ["masked.service"]),
            ("sub:running getty", ["getty@tty1.service"]),
            ("unit:nginx", []),                                              # unknown prefix: a plain word
        ):
            filter_input.value = query
            await pilot.pause()
            assert sorted(rows(app)) == sorted(expected), query
        filter_input.value = ""
        await pilot.pause()
        assert len(rows(app)) == 11


async def test_start_flow_with_the_keyboard(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_services(pilot, app, app_context)
        await select(pilot, app, "nginx.service")
        await pilot.press("s")
        chooser = await wait_for_screen(pilot, app, LifecycleDialog)
        options = chooser.query_one("#lifecycle-options", OptionList)
        assert [options.get_option(a).disabled for a in ("start", "stop", "restart")] == [False, True, True]
        await pilot.press("enter")                                       # Start is highlighted
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        assert "Command: sudo -n -- systemctl start -- nginx.service" in dialog_text(app)
        assert confirm.focused.id == "cancel" or app.focused.id == "cancel"
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._busy and systemd_sim["changes"])
        assert systemd_sim["changes"] == [("start", "nginx.service")]
        await wait_until(pilot, lambda: rows(app)["nginx.service"][2] == "active")
        assert any("service.start nginx.service: done." in n.message for n in app._notifications)
        assert app_context.audit.recent(1)[0]["action"] == "service.start"


async def test_protected_service_offers_only_restart_with_a_warning(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_services(pilot, app, app_context)
        await select(pilot, app, "ssh.service")
        await pilot.press("s")
        chooser = await wait_for_screen(pilot, app, LifecycleDialog)
        options = chooser.query_one("#lifecycle-options", OptionList)
        assert options.get_option("stop").disabled and "protected service" in str(options.get_option("stop").prompt)
        assert "protected" in dialog_text(app)
        await pilot.press("enter")                                       # Restart: the only enabled option
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "HIGH RISK" in dialog_text(app) and "systemctl restart -- ssh.service" in dialog_text(app)
        await pilot.press("left", "enter")
        await wait_until(pilot, lambda: not view._busy and systemd_sim["changes"])
        assert systemd_sim["changes"] == [("restart", "ssh.service")]


async def test_protected_service_boot_disable_is_refused(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_services(pilot, app, app_context)
        await select(pilot, app, "ssh.service")
        await pilot.press("e")
        await wait_until(pilot, lambda: any("protected service" in n.message for n in app._notifications))
        assert len(app.screen_stack) == 1 and systemd_sim["changes"] == []


async def test_boot_toggle_enables_and_disables(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_services(pilot, app, app_context)
        await select(pilot, app, "nginx.service")
        await pilot.press("e")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "systemctl enable -- nginx.service" in dialog_text(app) and "use start for that" in dialog_text(app)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._busy and systemd_sim["changes"])
        await select(pilot, app, "cron.service")
        await pilot.press("e")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "systemctl disable -- cron.service" in dialog_text(app)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._busy and len(systemd_sim["changes"]) == 2)
        assert systemd_sim["changes"] == [("enable", "nginx.service"), ("disable", "cron.service")]


async def test_static_unit_cannot_be_toggled(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_services(pilot, app, app_context)
        await select(pilot, app, "oneshot.service")
        await pilot.press("e")
        await wait_until(pilot, lambda: any("no [Install] section" in n.message for n in app._notifications))
        assert systemd_sim["changes"] == []


async def test_cancelling_is_audited_and_closing_the_chooser_is_not(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_services(pilot, app, app_context)
        await select(pilot, app, "cron.service")
        await pilot.press("s")
        await wait_for_screen(pilot, app, LifecycleDialog)
        await pilot.press("escape")
        await pilot.pause()
        assert app_context.audit.recent() == []
        await pilot.press("s")
        await wait_for_screen(pilot, app, LifecycleDialog)
        await pilot.press("enter")                                       # Stop
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await pilot.pause()
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"]) == ("service.stop", "cancelled") and systemd_sim["changes"] == []


async def test_changes_need_sudo(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_services(pilot, app, app_context, sudo=False)
        assert "changes need sudo" in "\n".join(screen_lines(app))
        await select(pilot, app, "nginx.service")
        await pilot.press("s", "e")
        await pilot.pause()
        assert sum("needs sudo authentication" in n.message for n in app._notifications) == 2
        assert systemd_sim["changes"] == []


async def test_template_units_are_not_actionable(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_services(pilot, app, app_context)
        await select(pilot, app, "getty@.service")
        await pilot.press("s", "enter")
        await pilot.pause()
        assert sum("template" in n.message for n in app._notifications) == 2 and len(app.screen_stack) == 1


async def test_details_view(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_services(pilot, app, app_context, sudo=False)          # reading needs no sudo
        await select(pilot, app, "ssh.service")
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ServiceDetailsScreen)
        text = str(app.screen.query_one("#svc-details-text").render())
        assert "Active: active (running)" in text and "Protected" in text and "systemctl status" in text
        await pilot.press("escape")
        await pilot.pause()
        assert len(app.screen_stack) == 1


async def test_failed_action_is_reported(app_context, systemd_sim):
    systemd_sim["fail"]["start"] = (1, "Job for nginx.service failed.")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_services(pilot, app, app_context)
        await select(pilot, app, "nginx.service")
        await pilot.press("s")
        await wait_for_screen(pilot, app, LifecycleDialog)
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._busy and systemd_sim["changes"])
        await wait_until(pilot, lambda: any("Nothing was retried" in n.message for n in app._notifications))


async def test_listing_error_and_help(app_context, fake_runner):
    from pyoctopus.core.results import Outcome
    fake_runner.script(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"],
                       returncode=1, stderr="System has not been booted with systemd", outcome=Outcome.FAILURE)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_services(pilot, app, app_context)
        assert "systemd is not running" in "\n".join(screen_lines(app))
    documented = " ".join(keys for section, entries in SHORTCUTS if section == "Service Management"
                          for keys, _ in entries)
    for key in ("/", "Enter", "s", "e", "r"):
        assert key in documented.split()


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_layout_fits_the_terminal(app_context, systemd_sim, size):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await open_services(pilot, app, app_context)
        assert HINT in "\n".join(screen_lines(app)) and "q Quit" in await footer_line(pilot, app)
        await select(pilot, app, "ssh.service")
        await pilot.press("s")
        await wait_for_screen(pilot, app, LifecycleDialog)
        await pilot.pause(0.1)
        assert "Cancel" in "\n".join(screen_lines(app)) and "Restart" in "\n".join(screen_lines(app))
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.pause(0.1)
        lines = screen_lines(app)
        text = "\n".join(lines)
        assert "Confirm" in text and "Cancel" in text and "systemctl restart -- ssh.service" in text
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)
        button = app.screen.query_one("#cancel", Button)
        await pilot.click(button)                                         # mouse works too
        await pilot.pause()
        assert app_context.audit.recent(1)[0]["outcome"] == "cancelled"


async def test_refresh_error_notes_and_reload(app_context, systemd_sim, fake_runner, monkeypatch):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_services(pilot, app, app_context)
        monkeypatch.setattr(view, "collect", lambda: (_ for _ in ()).throw(RuntimeError("bus gone")))
        await pilot.press("r")
        await wait_until(pilot, lambda: "refresh failed" in "\n".join(screen_lines(app)))
    from pyoctopus.services.service_admin import ServiceList
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_services(pilot, app, app_context)
        view.apply(ServiceList(view.listing.services, notes=("Boot states unavailable: access denied",)))
        await pilot.pause()
        assert "Boot states unavailable" in "\n".join(screen_lines(app))


async def test_empty_list_busy_guard_and_crash(app_context, systemd_sim, monkeypatch):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_services(pilot, app, app_context)
        await pilot.press("slash", *"zzz-nothing", "enter")
        await pilot.press("s")
        await pilot.pause()
        assert any("Select a service" in n.message for n in app._notifications)
        app.query_one("#svc-filter", Input).value = ""
        await pilot.pause()
        await select(pilot, app, "nginx.service")
        view._busy = True
        await pilot.press("s")
        await pilot.pause()
        assert any("already in progress" in n.message for n in app._notifications)
        view._busy = False
        monkeypatch.setattr(app_context.service_admin, "options", lambda unit: 1 / 0)
        await pilot.press("s")
        await wait_until(pilot, lambda: any("stopped unexpectedly" in n.message for n in app._notifications))
        assert not view._busy


async def test_cancel_audit_failure_and_verification_warning(app_context, systemd_sim, monkeypatch):
    from pyoctopus.core.errors import DatabaseError
    systemd_sim["no_effect"] = {"enable"}
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_services(pilot, app, app_context)
        await select(pilot, app, "nginx.service")
        await pilot.press("e")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: any(n.title == "Done, with warnings" for n in app._notifications))
        monkeypatch.setattr(app_context.service_admin, "record_cancelled",
                            lambda plan: (_ for _ in ()).throw(DatabaseError("disk full")))
        await pilot.press("e")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await pilot.pause()
        assert any("could not be audited" in n.message for n in app._notifications) and not view._busy


async def test_unreadable_state_in_chooser_and_details(app_context, systemd_sim, monkeypatch):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_services(pilot, app, app_context)
        await select(pilot, app, "nginx.service")
        monkeypatch.setattr(app_context.service_admin, "state", lambda unit: "Failed to connect to bus")
        await pilot.press("s")
        await wait_until(pilot, lambda: any("could not be read" in n.message for n in app._notifications))
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ServiceDetailsScreen)
        assert "Unavailable: Failed to connect to bus" in str(app.screen.query_one("#svc-details-text").render())
        await pilot.click("#close")
        await pilot.pause()
        assert len(app.screen_stack) == 1


async def test_chooser_cancel_button(app_context, systemd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_services(pilot, app, app_context)
        await select(pilot, app, "cron.service")
        await pilot.press("s")
        await wait_for_screen(pilot, app, LifecycleDialog)
        await pilot.click("#cancel")
        await pilot.pause()
        assert len(app.screen_stack) == 1 and app_context.audit.recent() == []
