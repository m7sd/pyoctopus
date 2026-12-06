"""Stage 8.2 on the User & Access screen: 'p' sets a password behind 'sudo -k' (the TUI is suspended;
FakeRunner records the interactive run instead of starting it), the offer after creating a user, and
'c' / 'd' on the Groups tab. Everything acts on the fake account files under tmp_path."""

from contextlib import contextmanager

import pytest
from textual.app import SuspendNotSupported
from textual.widgets import Button, DataTable, Input, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.core.errors import DatabaseError
from pyoctopus.ui.screens.users import GROUP_HINT, DeleteGroupDialog
from pyoctopus.ui.widgets.dialogs import ConfirmDialog, InputDialog
from pyoctopus.ui.widgets.help import SHORTCUTS
from tests.ui.test_branding import screen_lines
from tests.ui.test_users_view import open_accounts, select_user, settle, start_form, wait_for_screen, wait_until

SIZE = (140, 50)


def text_of(app):
    return " ".join(str(w.render()) for w in app.screen.query(Static))


def messages(app):
    return [n.message for n in app._notifications]


@pytest.fixture
def suspended(monkeypatch):
    """Stand-in for App.suspend: records that the interface was suspended around the interactive run."""
    log = []

    def install(app):
        @contextmanager
        def fake_suspend():
            log.append("suspended")
            yield
            log.append("resumed")
        monkeypatch.setattr(app, "suspend", fake_suspend)
        return log
    return install


# ---------------------------------------------------------------- passwords

async def test_p_needs_sudo(app_context, account_sim, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await select_user(pilot, app, app_context, "alice", sudo=False)
        await pilot.press("p")
        await wait_until(pilot, lambda: any("needs sudo authentication" in m for m in messages(app)))
        assert fake_runner.interactive == [] and not isinstance(app.screen, ConfirmDialog)


async def test_set_password_with_reauthentication(app_context, account_sim, fake_runner, suspended, monkeypatch):
    printed = []
    monkeypatch.setattr("builtins.print", lambda *args, **kwargs: printed.append(" ".join(map(str, args))))
    account_sim["password"]["alice"] = "NP"
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        log = suspended(app)
        view = await select_user(pilot, app, app_context, "alice")
        await pilot.press("p")
        await wait_for_screen(pilot, app, ConfirmDialog)
        text = text_of(app)
        assert "Set a new password for 'alice'?" in text and "has no password yet" in text
        assert "Command: sudo -k -- passwd -- alice" in text and "sudo first asks for YOUR password" in text
        assert app.focused.id == "cancel" and fake_runner.interactive == []
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and fake_runner.interactive)
        assert fake_runner.interactive == [("passwd", "--", "alice")] and log == ["suspended", "resumed"]
        assert account_sim["password"]["alice"] == "P"
        await wait_until(pilot, lambda: "user.password_set alice: done." in messages(app))
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"]) == ("user.password_set", "success")
    shown = "\n".join(printed)
    assert "sudo asks for YOUR password" in shown and "PyOctopus never sees either password" in shown


async def test_password_refused_without_a_sudo_password_prompt(app_context, account_sim, fake_runner):
    fake_runner.reauth_required = False
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await select_user(pilot, app, app_context, "alice")
        await pilot.press("p")
        await wait_until(pilot, lambda: any("cannot confirm it is you" in m for m in messages(app)))
        assert not view._account_busy and fake_runner.interactive == []


async def test_password_cancel_is_audited(app_context, account_sim, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("p")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await wait_until(pilot, lambda: not view._account_busy)
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"]) == ("user.password_set", "cancelled")
        assert fake_runner.interactive == []


async def test_password_without_terminal_suspension(app_context, account_sim, fake_runner, monkeypatch):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        @contextmanager
        def unsupported():
            raise SuspendNotSupported()
            yield
        monkeypatch.setattr(app, "suspend", unsupported)
        view = await select_user(pilot, app, app_context, "alice")
        await pilot.press("p")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: any("Cannot suspend the interface" in m for m in messages(app)))
        assert not view._account_busy and fake_runner.interactive == []
        assert "sudo passwd -- alice" in messages(app)[-1]


async def test_password_failure_is_reported(app_context, account_sim, fake_runner, suspended):
    from pyoctopus.core.results import Outcome
    fake_runner.reauth_result = (1, Outcome.FAILURE)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        suspended(app)
        view = await select_user(pilot, app, app_context, "alice")
        await pilot.press("p")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: any("a wrong sudo password" in m for m in messages(app)))
        assert not view._account_busy and app_context.audit.recent(1)[0]["outcome"] == "failure"


async def test_offer_to_set_a_password_after_creating_a_user(app_context, useradd_sim, account_sim, fake_runner,
                                                            suspended):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        suspended(app)
        view = await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")                                          # create
        await wait_until(pilot, lambda: isinstance(app.screen, ConfirmDialog) and "Set a password?" in text_of(app)
                         or "Set a password now?" in text_of(app))
        assert "'erin' was created without a password" in text_of(app)
        await pilot.press("y")                                          # yes, set one → its own plan and dialog
        await wait_until(pilot, lambda: "Set a new password for 'erin'?" in text_of(app))
        await pilot.press("y")
        await wait_until(pilot, lambda: fake_runner.interactive == [("passwd", "--", "erin")]
                         and not view._account_busy)
        actions = [e["action"] for e in app_context.audit.recent(2)]
        assert actions == ["user.password_set", "user.create"]


async def test_declining_the_offer_runs_nothing(app_context, useradd_sim, account_sim, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: "Set a password now?" in text_of(app))
        await pilot.press("n")
        await wait_until(pilot, lambda: not isinstance(app.screen, ConfirmDialog) and not view._account_busy)
        assert fake_runner.interactive == [] and app_context.audit.recent(1)[0]["action"] == "user.create"


async def test_no_offer_when_creation_fails(app_context, useradd_sim, account_sim):
    useradd_sim["mode"] = "clean_fail"
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and any("failed" in m for m in messages(app)))
        await pilot.pause(0.2)
        assert not isinstance(app.screen, ConfirmDialog)


# ---------------------------------------------------------------- groups

async def open_groups(pilot, app, app_context, sudo=True):
    app_context.set_sudo_cached(sudo)
    view = await open_accounts(pilot, app)
    await pilot.press("right_square_bracket")
    await pilot.pause()
    return view


def group_names(app):
    table = app.query_one("#groups-table", DataTable)
    return [str(table.get_row_at(i)[0]) for i in range(table.row_count)]


async def select_group(pilot, app, name):
    table = app.query_one("#groups-table", DataTable)
    table.focus()
    table.move_cursor(row=group_names(app).index(name))
    await pilot.pause()


async def test_create_a_group(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_groups(pilot, app, app_context)
        assert GROUP_HINT in "\n".join(screen_lines(app))
        await pilot.press("c")
        dialog = await wait_for_screen(pilot, app, InputDialog)
        dialog.query_one("#value", Input).value = "Bad Name"
        await pilot.press("enter")
        assert isinstance(app.screen, InputDialog) and "group name" in str(dialog.query_one("#error").render()).lower()
        dialog.query_one("#value", Input).value = "web"
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        assert "Create the group 'web'?" in text_of(app) and "Command: sudo -n -- groupadd -- web" in text_of(app)
        await pilot.press("y")
        await wait_until(pilot, lambda: "group.create web: done (GID 1012)." in messages(app))
        await settle(pilot, view)
        await wait_until(pilot, lambda: "web" in group_names(app))
        assert account_sim["calls"] == [("groupadd", "--", "web")]


async def test_create_group_refusal_and_close(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_groups(pilot, app, app_context)
        await pilot.press("c")
        dialog = await wait_for_screen(pilot, app, InputDialog)
        dialog.query_one("#value", Input).value = "developers"
        await pilot.press("enter")
        await wait_until(pilot, lambda: any("already exists" in m for m in messages(app)))
        assert not view._account_busy and account_sim["calls"] == []
        await pilot.press("c")
        await wait_for_screen(pilot, app, InputDialog)
        await pilot.press("escape")                                     # closed: nothing planned or audited
        await wait_until(pilot, lambda: not isinstance(app.screen, InputDialog))
        assert app_context.audit.recent() == []


async def test_delete_a_group_with_typed_confirmation(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_groups(pilot, app, app_context)
        await select_group(pilot, app, "developers")
        await pilot.press("d")
        dialog = await wait_for_screen(pilot, app, DeleteGroupDialog)
        text = text_of(app)
        assert "Members who lose this group: alice, bob" in text
        assert "Command: sudo -n -- groupdel -- developers" in text
        confirm = dialog.query_one("#confirm", Button)
        assert confirm.disabled
        await pilot.press(*"develop", "enter")                          # incomplete: nothing happens
        assert isinstance(app.screen, DeleteGroupDialog) and confirm.disabled
        await pilot.press(*"ers")
        assert not confirm.disabled
        await pilot.click("#confirm")
        await wait_until(pilot, lambda: "group.delete developers: done." in messages(app))
        await settle(pilot, view)
        await wait_until(pilot, lambda: "developers" not in group_names(app))


async def test_delete_group_by_enter_and_cancel(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_groups(pilot, app, app_context)
        await select_group(pilot, app, "developers")
        await pilot.press("d")
        await wait_for_screen(pilot, app, DeleteGroupDialog)
        await pilot.press("escape")
        await wait_until(pilot, lambda: not view._account_busy)
        assert app_context.audit.recent(1)[0]["outcome"] == "cancelled" and account_sim["calls"] == []
        await pilot.press("d")
        await wait_for_screen(pilot, app, DeleteGroupDialog)
        await pilot.click("#cancel")
        await wait_until(pilot, lambda: not view._account_busy)
        await pilot.press("d")
        await wait_for_screen(pilot, app, DeleteGroupDialog)
        await pilot.press(*"developers", "enter")
        await wait_until(pilot, lambda: account_sim["calls"] == [("groupdel", "--", "developers")])


@pytest.mark.parametrize("name, reason", [("sudo", "protected system group"), ("alice", "primary group of alice")])
async def test_protected_groups_cannot_be_deleted(app_context, account_sim, name, reason):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_groups(pilot, app, app_context)
        await select_group(pilot, app, name)
        await pilot.press("d")
        await wait_until(pilot, lambda: any(reason in m for m in messages(app)))
        assert not isinstance(app.screen, DeleteGroupDialog) and account_sim["calls"] == []


async def test_group_keys_need_sudo_and_a_selection(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_groups(pilot, app, app_context, sudo=False)
        await pilot.press("c")
        await wait_until(pilot, lambda: any("Changing groups needs sudo" in m for m in messages(app)))
        app_context.set_sudo_cached(True)
        app.query_one("#group-filter", Input).value = "no-such-group"
        await pilot.pause(0.2)
        app.query_one("#groups-table", DataTable).focus()
        await pilot.press("d")
        await wait_until(pilot, lambda: "Select a group in the list first." in messages(app))
        assert not view._account_busy


async def test_group_cancel_audit_failure(app_context, account_sim, monkeypatch):
    def broken(plan):
        raise DatabaseError("database is locked")
    monkeypatch.setattr(app_context.group_admin, "record_cancelled", broken)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_groups(pilot, app, app_context)
        await pilot.press("c")
        dialog = await wait_for_screen(pilot, app, InputDialog)
        dialog.query_one("#value", Input).value = "web"
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await wait_until(pilot, lambda: any("could not be audited: database is locked" in m for m in messages(app)))


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_new_dialogs_fit(app_context, account_sim, size):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await select_user(pilot, app, app_context, "alice")
        assert "c new p passwd" in "\n".join(screen_lines(app))
        await pilot.press("p")
        await wait_for_screen(pilot, app, ConfirmDialog)
        text = "\n".join(screen_lines(app))
        assert "sudo -k -- passwd -- alice" in text and "Continue" in text and "Cancel" in text
        await pilot.press("n")
        await pilot.press("right_square_bracket")
        await pilot.pause()
        assert GROUP_HINT in "\n".join(screen_lines(app))
        await select_group(pilot, app, "developers")
        await pilot.press("d")
        await wait_for_screen(pilot, app, DeleteGroupDialog)
        lines = screen_lines(app)
        assert all(len(line) <= size[0] for line in lines)
        assert "Confirm Delete" in "\n".join(lines) and "Cancel" in "\n".join(lines)


def test_help_lists_the_new_keys():
    users = dict(SHORTCUTS)["User & Access"]
    keys = [key for key, _ in users]
    assert "p" in keys and "c / d" in keys
    assert "YOUR password" in dict(users)["p"]
