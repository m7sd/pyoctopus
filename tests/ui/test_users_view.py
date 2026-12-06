"""User & Access (module 3): Users and Groups (4.2), creation (4.3), lock/disable and deletion (4.4).

Fake accounts only: nothing here runs an account command on the host.
"""

from contextlib import contextmanager

import pytest
from textual.widgets import Button, Checkbox, DataTable, Input, ListView, OptionList, Select, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.core.results import Outcome
from pyoctopus.ui.screens.users import (
    AccountStateDialog,
    AccountsView,
    CreateUserDialog,
    DeleteUserDialog,
    AddSSHKeyDialog,
    GroupMembershipDialog,
    SSHKeysDialog,
    UserDetailsScreen,
)
from pyoctopus.ui.widgets.dialogs import ConfirmDialog
from pyoctopus.ui.widgets.help import SHORTCUTS
from tests.ui.test_branding import footer_line, screen_lines
from tests.conftest import ECDSA_FP, ECDSA_KEY, ED25519_FP, ED25519_KEY
from tests.ui.test_keyboard import focus_is_inside, shown_keys

PW_STATUS = ["passwd", "--status", "--all"]
SIZE = (140, 50)


async def open_accounts(pilot, app):
    await pilot.press("3")
    view = app.query_one(AccountsView)
    await settle(pilot, view)
    return view


async def settle(pilot, view):
    """Wait until the in-flight read has been applied (this view refreshes only every 60 s)."""
    for _ in range(100):
        await pilot.pause(0.05)
        if view.snapshot is not None and not view._refresh_busy:
            return
    raise AssertionError("accounts did not load")


def rows(app, table_id):
    table = app.query_one(table_id, DataTable)
    return [[str(c) for c in table.get_row_at(i)] for i in range(table.row_count)]


def by_user(app):
    """users-table rows keyed by user: (User, UID, Type, Password, Expiry, Primary, Groups, Home, Shell)."""
    return {r[0]: r for r in rows(app, "#users-table")}


def script_privileged(fake_runner):
    fake_runner.script(PW_STATUS, stdout="root L 01/01/2026 0 99999 7 -1\ntester P x\nalice L x\nbob NP x\n")
    fake_runner.script(["chage", "--list", "--", "tester"], stdout="Account expires\t: never\n")
    fake_runner.script(["chage", "--list", "--", "alice"], stdout="Account expires\t: Jan 02, 1970\n")
    fake_runner.script(["chage", "--list", "--", "bob"], stdout="Account expires\t: Dec 31, 2099\n")


def privileged_calls(fake_runner):
    return [argv for argv, _ in fake_runner.calls if argv[0] in ("passwd", "chage")]


# ---- rendering

async def test_users_tab_lists_accounts_with_groups_and_types(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        table = by_user(app)
        assert [r[0] for r in rows(app, "#users-table")][:3] == ["tester", "alice", "bob"]   # human first
        assert table["alice"][1:3] == ["1001", "human"]
        assert table["alice"][5:] == ["alice", "sudo, developers", "/home/alice", "/bin/bash"]
        assert table["bob"][6] == "developers, docker"
        assert table["root"][2] == "system" and table["nobody"][2] == "system" and table["sshd"][2] == "system"
        assert table["sshd"][5] == "nogroup"
        assert table["daemon"][5] == "1 (missing)"                   # GID without a group entry


async def test_groups_tab_includes_primary_members_and_privilege_notes(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        await pilot.press("right_square_bracket")
        groups = {r[0]: r for r in rows(app, "#groups-table")}
        assert groups["developers"][1:] == ["1010", "alice, bob", "regular"]
        assert groups["alice"][2:] == ["alice", "user's private group"]          # primary-group member
        assert groups["nogroup"][2] == "sshd, nobody"
        assert groups["shadow"][3] == "root-equivalent (blocked)"
        assert groups["sudo"][3] == "sudo via default rule (unverified)"
        assert groups["docker"][3] == "root-equivalent"
        assert "logs" in groups["adm"][3]


# ---- privileged state

async def test_without_sudo_nothing_privileged_is_run_and_state_is_not_assumed(app_context, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        table = by_user(app)
        assert table["alice"][3:5] == ["needs sudo", "needs sudo"]
        assert all(r[3] not in ("usable", "never") for r in table.values())
        assert privileged_calls(fake_runner) == []                   # no sudo prompt, no privileged read
        assert "needs sudo authentication (press 'a')" in "\n".join(screen_lines(app))


async def test_with_sudo_password_and_expiry_are_shown(app_context, fake_runner):
    script_privileged(fake_runner)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        table = by_user(app)
        assert table["tester"][3:5] == ["usable", "never"]
        assert table["alice"][3:5] == ["locked", "expired 1970-01-02"]
        assert table["bob"][3:5] == ["no password", "2099-12-31"]
        assert table["root"][3:5] == ["locked", "not read"]          # expiry only read for human accounts
        assert table["sshd"][3] == "not listed"
        assert sorted(privileged_calls(fake_runner)) == sorted(
            [tuple(PW_STATUS)] + [("chage", "--list", "--", n) for n in ("tester", "alice", "bob")])


async def test_refused_privileged_read_is_unavailable_not_unlocked(app_context, fake_runner):
    fake_runner.script(PW_STATUS, returncode=1, outcome=Outcome.FAILURE, stderr="passwd: cannot open /etc/shadow")
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        assert by_user(app)["alice"][3:5] == ["unavailable", "unavailable"]
        assert "cannot open /etc/shadow" in "\n".join(screen_lines(app))


async def test_expired_sudo_during_the_read_shows_needs_sudo_not_unlocked(app_context, fake_runner):
    # sudo's own refusal means the cached credentials expired: PyOctopus is no longer authenticated.
    fake_runner.script(PW_STATUS, returncode=1, outcome=Outcome.DENIED, stderr="sudo: a password is required")
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_accounts(pilot, app)
        for _ in range(40):
            await pilot.pause(0.05)
            if not app_context.sudo_available and not view._refresh_busy:
                break
        assert by_user(app)["alice"][3:5] == ["needs sudo", "needs sudo"]
        assert "sudo not authenticated" in "\n".join(screen_lines(app))


async def test_one_unreadable_expiry_is_marked_unavailable(app_context, fake_runner):
    script_privileged(fake_runner)
    fake_runner.script(["chage", "--list", "--", "bob"], returncode=1, outcome=Outcome.FAILURE, stderr="boom")
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        assert by_user(app)["bob"][4] == "unavailable" and by_user(app)["tester"][4] == "never"


async def test_periodic_refresh_does_not_repeat_privileged_reads(app_context, fake_runner):
    script_privileged(fake_runner)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_accounts(pilot, app)
        reads = len(privileged_calls(fake_runner))
        for _ in range(2):                                          # timer ticks re-read only the files
            view.refresh_now()
            await settle(pilot, view)
        assert len(privileged_calls(fake_runner)) == reads
        await pilot.press("r")                                      # explicit refresh re-reads
        await settle(pilot, view)
        assert len(privileged_calls(fake_runner)) == 2 * reads
        assert by_user(app)["alice"][3] == "locked"                 # cached state still shown


async def test_authenticating_sudo_loads_the_privileged_state(app_context, fake_runner, monkeypatch):
    script_privileged(fake_runner)

    @contextmanager
    def fake_suspend():
        yield
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_accounts(pilot, app)
        assert by_user(app)["tester"][3] == "needs sudo"
        monkeypatch.setattr(app, "suspend", fake_suspend)
        await pilot.press("a")
        await settle(pilot, view)
        assert by_user(app)["tester"][3] == "usable"


# ---- details

async def test_details_show_full_information_and_state(app_context, fake_runner):
    script_privileged(fake_runner)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        app.query_one("#users-table", DataTable).focus()
        await pilot.press("down", "enter")                          # alice
        assert isinstance(app.screen, UserDetailsScreen)
        text = str(app.screen.query_one("#details-text").render())
        assert "Supplementary groups: sudo, developers" in text
        assert "Effective permissions" in text and "not proof of effective sudo privileges" not in text
        assert "disabled: password locked and account expired" in text
        await pilot.press("escape")
        assert not isinstance(app.screen, UserDetailsScreen)
        await pilot.press("up", "enter")                            # tester
        text = str(app.screen.query_one("#details-text").render())
        assert "This is the account running PyOctopus." in text and "Account state: active" in text


async def test_details_without_sudo_say_state_is_unknown(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        app.query_one("#users-table", DataTable).focus()
        await pilot.press("down", "down", "enter")                  # bob
        text = str(app.screen.query_one("#details-text").render())
        assert "Account state: unknown" in text and "needs sudo" in text
        assert "Administrative groups" not in text                  # bob is not in sudo/admin


# ---- keyboard, filtering, selection

async def test_keyboard_navigation(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_accounts(pilot, app)
        assert focus_is_inside(app, "users")
        await pilot.press("right_square_bracket")
        assert view.tab == "groups"
        await pilot.press("right_square_bracket")
        assert view.tab == "users"                                  # wraps
        await pilot.press("slash")
        assert app.focused is app.query_one("#user-filter", Input)
        await pilot.press(*"dock", "enter")
        assert [r[0] for r in rows(app, "#users-table")] == ["bob"]
        assert app.focused is app.query_one("#users-table", DataTable)
        await pilot.press("escape")
        assert app.focused is app.query_one("#nav", ListView)


async def test_tab_keys_work_while_a_table_has_focus(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_accounts(pilot, app)
        app.query_one("#users-table", DataTable).focus()
        await pilot.press("right_square_bracket")
        await pilot.pause(0.2)
        assert view.tab == "groups" and app.query_one("#acct-tabs").active == "tab-groups"
        assert app.focused is app.query_one("#groups-table", DataTable)


async def test_filters(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        await pilot.press("slash", *"1001")
        assert [r[0] for r in rows(app, "#users-table")] == ["alice"]
        await pilot.press("escape", "right_square_bracket", "slash", *"alice")
        assert [r[0] for r in rows(app, "#groups-table")] == ["sudo", "alice", "developers"]
        await pilot.press("escape")
        assert app.focused is app.query_one("#groups-table", DataTable)
        assert app.query_one("#group-filter", Input).value == "alice"                # kept


async def test_typing_shortcut_characters_in_the_filter_stays_text(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        await pilot.press("slash", "r", "1", "a", "q", "right_square_bracket")
        assert app.query_one("#user-filter", Input).value == "r1aq]"
        assert app.current_module == "users" and app.return_code is None and app_context.audit.recent() == []


async def test_selection_and_scroll_survive_refresh(app_context, account_files):
    extra = "".join(f"user{i:03d}:x:{2000 + i}:100::/home/user{i:03d}:/bin/bash\n" for i in range(120))
    account_files["passwd"].write_text(account_files["passwd"].read_text() + extra)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_accounts(pilot, app)
        table = app.query_one("#users-table", DataTable)
        table.focus()
        await pilot.press(*["down"] * 60)
        selected = str(table.get_row_at(table.cursor_row)[0])
        scrolled = table.scroll_y
        assert scrolled > 0
        await pilot.press("r")
        await settle(pilot, view)
        await pilot.pause(0.2)
        assert str(table.get_row_at(table.cursor_row)[0]) == selected
        assert table.scroll_y == scrolled


# ---- bad data, sanitisation, width

async def test_unreadable_passwd_is_reported_not_fatal(app_context, account_files):
    account_files["passwd"].unlink()
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        assert rows(app, "#users-table") == []
        assert "Unavailable: Cannot read" in "\n".join(screen_lines(app)) and app.return_code is None


async def test_malformed_lines_are_noted(app_context, account_files):
    account_files["passwd"].write_text(account_files["passwd"].read_text() + "garbage\nx:y\n")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        assert "Skipped 2 malformed" in "\n".join(screen_lines(app))
        assert "alice" in by_user(app)


async def test_host_controlled_strings_are_sanitised(app_context, account_files, fake_runner):
    evil = "ev\x1b]0;PWNED\x07il"
    account_files["passwd"].write_text(account_files["passwd"].read_text() +
                                       f"{evil}:x:1500:1500:[red]markup[/] \u202ex:/home/{evil}:/bin/bash\n")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        escaped = "ev\\x1b]0;PWNED\\x07il"
        assert escaped in by_user(app)
        screen = "\n".join(screen_lines(app))
        assert "\x1b" not in screen and "\x07" not in screen
        table = app.query_one("#users-table", DataTable)
        table.focus()
        table.move_cursor(row=[r[0] for r in rows(app, "#users-table")].index(escaped))
        await pilot.press("enter")
        text = str(app.screen.query_one("#details-text").render())
        assert "[red]markup[/] \\u202ex" in text and f"/home/{escaped}" in text and "\x1b" not in text


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_long_values_are_clipped_and_fit_the_terminal(app_context, account_files, size):
    long_name = "a" * 32
    long_home = "/srv/" + "very-long-directory-name/" * 4 + long_name
    account_files["passwd"].write_text(account_files["passwd"].read_text() +
                                       f"{long_name}:x:1600:1600::{long_home}:/bin/bash\n")
    groups = ",".join(f"g{i}" for i in range(30))
    account_files["group"].write_text(account_files["group"].read_text() +
                                      "".join(f"g{i}:x:{3000 + i}:{long_name}\n" for i in range(30)))
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await open_accounts(pilot, app)
        row = by_user(app)["a" * 19 + "…"]
        assert row[7].endswith("…") and len(row[7]) == 22
        assert row[6].endswith("…") and len(row[6]) == 28
        lines = screen_lines(app)
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)
        assert "Password" in "\n".join(lines)                       # security columns visible at 80 cols
        assert groups                                               # (full list is in the details)


# ---- safety: nothing in this screen can change an account

async def test_only_the_approved_account_actions_exist(app_context, fake_runner):
    """Stage 4.6: create, lock/disable, delete, groups, sudo and SSH keys. Other keys do nothing."""
    script_privileged(fake_runner)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        app.query_one("#users-table", DataTable).focus()
        view_actions = {b.action for b in AccountsView.BINDINGS}
        assert view_actions == {"next_tab", "previous_tab", "filter", "reload", "create_user", "account_state",
                                "delete_user", "group_membership", "sudo_access", "ssh_keys", "leave_filter",
                                "set_password"}
        await pilot.press("x", "n", "e", "m", "z")                  # unused keys do nothing
        from tests.conftest import ACCOUNT_COMMANDS
        account_calls = [argv for argv, _ in fake_runner.calls if argv[0] in ACCOUNT_COMMANDS]
        assert account_calls and all(argv[0] in ("passwd", "chage") for argv in account_calls)
        assert app_context.audit.recent() == [] and len(app.screen_stack) == 1


async def test_help_documents_the_keys_this_screen_shows(app_context):
    def normalise(keys):
        return keys.lower().replace(" ", "").replace("⏎", "enter")

    documented = "|".join(normalise(keys) for _, section in SHORTCUTS for keys, _ in section)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        seen = set(shown_keys(app))
        app.query_one("#users-table", DataTable).focus()
        await pilot.pause()
        seen |= shown_keys(app)
        await pilot.press("slash")
        seen |= shown_keys(app)
        assert {"[ ]", "/", "⏎"} <= seen
        assert [k for k in seen if normalise(k) not in documented] == []
        # The per-account keys are in the Users tab's hint line; each must be documented in help.
        from pyoctopus.ui.screens.users import ACTION_HINT
        hint_keys = ACTION_HINT.split()[::2]
        assert hint_keys == ["c", "p", "l", "d", "g", "s", "k", "⏎"]
        assert [k for k in hint_keys if normalise(k) not in documented] == []


# ---- Stage 4.3: creating a user



async def wait_for_screen(pilot, app, kind):
    for _ in range(60):
        await pilot.pause(0.05)
        if isinstance(app.screen, kind):
            return app.screen
    raise AssertionError(f"{kind.__name__} did not open (screen: {type(app.screen).__name__})")


async def wait_until(pilot, condition):
    for _ in range(60):
        await pilot.pause(0.05)
        if condition():
            return
    raise AssertionError("condition not met")


def form_error(app):
    return str(app.screen.query_one("#new-error", Static).render())


async def start_form(pilot, app, app_context):
    app_context.set_sudo_cached(True)
    view = await open_accounts(pilot, app)
    await pilot.press("c")
    await wait_for_screen(pilot, app, CreateUserDialog)
    return view


async def test_create_needs_sudo_and_says_how(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_accounts(pilot, app)
        await pilot.press("c")
        await pilot.pause()
        assert len(app.screen_stack) == 1
        assert any("needs sudo authentication: press 'a'" in n.message for n in app._notifications)
        assert "creating a user needs sudo" in "\n".join(screen_lines(app))
        assert app_context.audit.recent() == []


async def test_c_creates_a_user_or_a_group_depending_on_the_tab(app_context):
    from pyoctopus.ui.widgets.dialogs import InputDialog
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        assert "c new p passwd" in "\n".join(screen_lines(app))    # the Users tab's hint line
        await pilot.press("right_square_bracket", "c")
        dialog = await wait_for_screen(pilot, app, InputDialog)       # the Groups tab: a new group
        assert dialog._title == "New group" and "c new p passwd" not in "\n".join(screen_lines(app))


async def test_keyboard_only_creation(app_context, useradd_sim, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "tab")                            # → shell selector
        assert isinstance(app.focused, Select) or app.focused.id == "new-shell"
        await pilot.press("enter", "up", "enter")                    # open, choose /bin/sh, close
        assert app.screen.query_one("#new-shell", Select).value == "/bin/sh"
        await pilot.press("tab", *"Erin Smith", "enter")
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        text = " ".join(str(s.render()) for s in confirm.query(Static))
        assert ("Command: sudo -n -- useradd --create-home --user-group --shell /bin/sh "
                "--comment 'Erin Smith' -- erin") in text
        assert "Home directory: /home/erin" in text and "Primary group: erin" in text
        assert "Login shell: /bin/sh" in text and "No password is set" in text
        assert app.focused.id == "cancel"                            # safe default
        await pilot.press("left", "enter")                           # Confirm
        await wait_until(pilot, lambda: useradd_sim["calls"] == 1 and not view._account_busy)
        assert any("user.create erin: done." in n.message for n in app._notifications)
        await settle(pilot, view)
        assert "erin" in by_user(app) and by_user(app)["erin"][8] == "/bin/sh"
        assert app_context.audit.recent(1)[0]["outcome"] == "success"


async def test_form_validates_inline_and_stays_open(app_context, useradd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await start_form(pilot, app, app_context)
        for name, expected in (("Root", "Invalid username"), ("sshd", "reserved"), ("a b", "Invalid username")):
            app.screen.query_one("#new-username", Input).value = name
            await pilot.press("enter")
            assert isinstance(app.screen, CreateUserDialog) and expected in form_error(app)
        app.screen.query_one("#new-username", Input).value = "erin"
        app.screen.query_one("#new-comment", Input).value = "Erin: admin"
        await pilot.press("enter")
        assert isinstance(app.screen, CreateUserDialog) and "Comment may not contain" in form_error(app)
        assert useradd_sim["calls"] == 0 and app_context.audit.recent() == []


async def test_refusal_after_the_fresh_check_reopens_the_form(app_context, useradd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await start_form(pilot, app, app_context)
        await pilot.press(*"ldapuser", "enter")
        await wait_until(pilot, lambda: isinstance(app.screen, CreateUserDialog) and form_error(app))
        assert "NSS source" in form_error(app)
        assert app.screen.query_one("#new-username", Input).value == "ldapuser"      # kept for editing
        assert useradd_sim["calls"] == 0


async def test_cancelling_the_confirmation_is_audited_and_runs_nothing(app_context, useradd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("escape")
        await pilot.pause()
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"]) == ("user.create", "cancelled")
        assert useradd_sim["calls"] == 0
        assert any("cancelled; nothing was run" in n.message for n in app._notifications)


async def test_closing_the_form_records_nothing(app_context, useradd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "escape")
        await pilot.pause()
        assert len(app.screen_stack) == 1 and app_context.audit.recent() == [] and useradd_sim["calls"] == 0


async def test_partial_failure_is_reported(app_context, useradd_sim):
    useradd_sim["mode"] = "partial"
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and useradd_sim["calls"] == 1)
        await pilot.pause(0.1)
        assert any("may be partly created" in n.message for n in app._notifications)
        assert app_context.audit.recent(1)[0]["outcome"] == "failure"


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_form_and_confirmation_fit_the_terminal(app_context, useradd_sim, size):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "tab", "tab", *"Erin Smith")
        await pilot.pause(0.1)
        text = "\n".join(screen_lines(app))
        assert "Next" in text and "Cancel" in text and "Login shell" in text
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.pause(0.1)
        lines = screen_lines(app)
        text = "\n".join(lines)
        assert "Confirm" in text and "Cancel" in text and "Command: sudo -n -- useradd" in text
        assert "-- erin" in text                                     # the whole command is visible
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)


async def test_second_change_is_refused_while_one_is_in_progress(app_context, useradd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        view.action_create_user()                                    # e.g. from the command palette
        await pilot.pause()
        assert any("already in progress" in n.message for n in app._notifications)
        assert isinstance(app.screen, ConfirmDialog)                 # no second form opened


async def test_no_shells_means_no_form(app_context, account_files):
    account_files["shells"].unlink()
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_accounts(pilot, app)
        await pilot.press("c")
        await pilot.pause()
        assert len(app.screen_stack) == 1
        assert any("No login shells" in n.message for n in app._notifications)


async def test_cancel_with_failing_audit_still_runs_nothing(app_context, useradd_sim, monkeypatch):
    from pyoctopus.core.errors import DatabaseError

    def broken(plan):
        raise DatabaseError("disk full")
    monkeypatch.setattr(app_context.account_admin, "record_cancelled", broken)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await pilot.pause()
        assert useradd_sim["calls"] == 0
        assert any("could not be audited" in n.message for n in app._notifications)


async def test_success_with_verification_warning_is_flagged(app_context, useradd_sim):
    useradd_sim["mode"] = "no_home"
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and useradd_sim["calls"] == 1)
        await pilot.pause(0.1)
        assert any(n.title == "Done, with warnings" and "was not created" in n.message for n in app._notifications)


async def test_unexpected_error_during_creation_is_reported(app_context, useradd_sim, monkeypatch):
    def crash(plan):
        raise RuntimeError("database vanished")
    monkeypatch.setattr(app_context.account_admin, "execute", crash)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await start_form(pilot, app, app_context)
        await pilot.press(*"erin", "enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy)
        await pilot.pause(0.1)
        assert any("stopped unexpectedly" in n.message for n in app._notifications)


async def test_form_buttons_work_with_the_mouse(app_context, useradd_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await start_form(pilot, app, app_context)
        await pilot.click("#cancel")
        await pilot.pause()
        assert len(app.screen_stack) == 1
        await pilot.press("c")
        await wait_for_screen(pilot, app, CreateUserDialog)
        await pilot.press(*"erin")
        await pilot.click("#next")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.click("#cancel")
        await pilot.pause()
        assert app_context.audit.recent(1)[0]["outcome"] == "cancelled" and useradd_sim["calls"] == 0


# ---- Stage 4.4: lock / unlock / disable / enable and deletion

async def select_user(pilot, app, app_context, name, *, sudo=True):
    app_context.set_sudo_cached(sudo)
    view = await open_accounts(pilot, app)
    table = app.query_one("#users-table", DataTable)
    table.focus()
    table.move_cursor(row=[r[0] for r in rows(app, "#users-table")].index(name))
    await pilot.pause()
    return view


def dialog_text(app):
    return " ".join(str(w.render()) for w in app.screen.query(Static))


async def test_lock_flow_with_the_keyboard(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("l")
        chooser = await wait_for_screen(pilot, app, AccountStateDialog)
        options = chooser.query_one("#state-options", OptionList)
        assert [options.get_option(a).disabled for a in ("lock", "unlock", "disable", "enable")] == \
            [False, True, False, True]
        assert "Password: usable" in dialog_text(app)
        await pilot.press("enter")                                   # "Lock password" is highlighted first
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        text = " ".join(str(w.render()) for w in confirm.query(Static))
        assert "Command: sudo -n -- usermod --lock -- bob" in text and "SSH key logins still work" in text
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        assert account_sim["calls"] == [("usermod", "--lock", "--", "bob")]
        await settle(pilot, view)
        assert by_user(app)["bob"][3] == "locked"
        assert app_context.audit.recent(1)[0]["action"] == "user.lock"


async def test_disable_flow_shows_the_expiry_command(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("l")
        await wait_for_screen(pilot, app, AccountStateDialog)
        await pilot.press("down", "enter")                           # unlock is disabled, so: disable
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        text = " ".join(str(w.render()) for w in confirm.query(Static))
        assert "usermod --expiredate 1 -- bob" in text and "including SSH keys" in text
        await pilot.press("left", "enter")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        assert account_sim["calls"] == [("usermod", "--expiredate", "1", "--", "bob")]


async def test_cancelling_a_state_change_is_audited(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("l")
        await wait_for_screen(pilot, app, AccountStateDialog)
        await pilot.press("enter")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("escape")
        await pilot.pause()
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"]) == ("user.lock", "cancelled") and account_sim["calls"] == []


async def test_closing_the_chooser_records_nothing(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("l")
        await wait_for_screen(pilot, app, AccountStateDialog)
        await pilot.press("escape")
        await pilot.pause()
        assert len(app.screen_stack) == 1 and app_context.audit.recent() == []


async def test_protected_account_is_refused_before_any_dialog(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await select_user(pilot, app, app_context, "tester")
        await pilot.press("l")
        await wait_for_screen(pilot, app, AccountStateDialog)
        await pilot.press("enter")                                   # lock
        await wait_until(pilot, lambda: any("running this PyOctopus session" in n.message
                                            for n in app._notifications))
        await pilot.press("d")
        await wait_until(pilot, lambda: sum("running this PyOctopus session" in n.message
                                            for n in app._notifications) == 2)
        assert not isinstance(app.screen, (ConfirmDialog, DeleteUserDialog)) and account_sim["calls"] == []


async def test_state_and_delete_need_sudo(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await select_user(pilot, app, app_context, "bob", sudo=False)
        await pilot.press("l", "d", "delete")
        await pilot.pause()
        assert len(app.screen_stack) == 1
        assert sum("needs sudo authentication" in n.message for n in app._notifications) == 3


async def test_unreadable_state_is_reported(app_context, fake_runner):
    fake_runner.script(PW_STATUS, returncode=1, outcome=Outcome.FAILURE, stderr="passwd: cannot open /etc/shadow")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("l")
        await wait_until(pilot, lambda: any("could not be read" in n.message for n in app._notifications))
        assert len(app.screen_stack) == 1


async def test_actions_need_a_selected_user(app_context, account_files):
    account_files["passwd"].write_text("")                          # empty list
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_accounts(pilot, app)
        await pilot.press("d")
        await pilot.pause()
        assert any("Select a user" in n.message for n in app._notifications)


async def test_delete_requires_the_typed_username(app_context, account_sim, tmp_path):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("d")
        dialog = await wait_for_screen(pilot, app, DeleteUserDialog)
        confirm = dialog.query_one("#confirm", Button)
        assert confirm.disabled and "Command: sudo -n -- userdel -- bob" in dialog_text(app)
        assert "/home/bob and the mail spool are kept" in dialog_text(app)
        await pilot.press(*"bo")
        assert confirm.disabled
        await pilot.press("enter")                                   # Enter does nothing until it matches
        assert isinstance(app.screen, DeleteUserDialog)
        await pilot.press("b")
        assert not confirm.disabled
        await pilot.press("enter")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        assert account_sim["calls"] == [("userdel", "--", "bob")]
        assert (tmp_path / "fake-root" / "home" / "bob").is_dir()
        await settle(pilot, view)
        assert "bob" not in by_user(app)
        assert app_context.audit.recent(1)[0]["outcome"] == "success"


async def test_home_removal_needs_the_opt_in_and_the_typed_path(app_context, account_sim, tmp_path):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("d")
        dialog = await wait_for_screen(pilot, app, DeleteUserDialog)
        confirm = dialog.query_one("#confirm", Button)
        assert not dialog.query_one("#confirm-home").display
        dialog.query_one("#remove-home", Checkbox).focus()
        await pilot.press("space")
        assert dialog.query_one("#confirm-home").display
        assert "userdel --remove -- bob" in dialog_text(app) and "permanently removed" in dialog_text(app)
        dialog.query_one("#confirm-name", Input).focus()
        await pilot.press(*"bob")
        assert confirm.disabled                                      # the home path is still missing
        dialog.query_one("#confirm-home", Input).focus()
        await pilot.press(*"/home/bob")
        assert not confirm.disabled
        await pilot.click("#confirm")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        assert account_sim["calls"] == [("userdel", "--remove", "--", "bob")]
        assert not (tmp_path / "fake-root" / "home" / "bob").exists()


async def test_home_removal_option_is_disabled_for_a_non_standard_home(app_context, account_sim, account_files):
    text = account_files["passwd"].read_text()
    account_files["passwd"].write_text(text.replace("bob:x:1002:1002::/home/bob:", "bob:x:1002:1002::/srv:"))
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("d")
        dialog = await wait_for_screen(pilot, app, DeleteUserDialog)
        assert dialog.query_one("#remove-home", Checkbox).disabled
        assert "not at the standard location" in dialog_text(app)


async def test_cancelling_deletion_is_audited_with_the_chosen_option(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("delete")
        dialog = await wait_for_screen(pilot, app, DeleteUserDialog)
        dialog.query_one("#remove-home", Checkbox).value = True
        await pilot.press("escape")
        await pilot.pause()
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"]) == ("user.delete", "cancelled") and account_sim["calls"] == []
        assert "--remove" in entry["command"]


async def test_failed_deletion_is_reported(app_context, account_sim):
    from pyoctopus.core.results import Outcome as O
    account_sim["fail"]["userdel"] = (8, "userdel: user bob is currently used by process 4242", O.FAILURE)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("d")
        await wait_for_screen(pilot, app, DeleteUserDialog)
        await pilot.press(*"bob", "enter")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        await pilot.pause(0.1)
        assert any("used by process 4242" in n.message and "Nothing was retried" in n.message
                   for n in app._notifications)


async def test_state_and_delete_are_only_on_the_users_tab(app_context):
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        await pilot.press("right_square_bracket", "l", "d")
        await pilot.pause()
        assert {"l", "d"}.isdisjoint(shown_keys(app)) and len(app.screen_stack) == 1


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_state_and_delete_dialogs_fit_the_terminal(app_context, account_sim, size):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await select_user(pilot, app, app_context, "bob")
        assert "q Quit" in await footer_line(pilot, app)
        await pilot.press("l")
        await wait_for_screen(pilot, app, AccountStateDialog)
        await pilot.pause(0.1)
        text = "\n".join(screen_lines(app))
        assert "Lock password" in text and "Enable account" in text and "Cancel" in text
        await pilot.press("escape")
        await pilot.pause()
        await pilot.press("d")
        dialog = await wait_for_screen(pilot, app, DeleteUserDialog)
        dialog.query_one("#remove-home", Checkbox).value = True
        await pilot.pause(0.1)
        lines = screen_lines(app)
        text = "\n".join(lines)
        assert "Confirm Delete" in text and "Cancel" in text and "userdel --remove -- bob" in text
        assert "Type the home directory" in text
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)


# ---- Stage 4.5: group membership and sudo

async def test_group_add_flow_with_the_keyboard(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("g")
        dialog = await wait_for_screen(pilot, app, GroupMembershipDialog)
        assert "Supplementary: developers, docker" in dialog_text(app)
        options = [str(o[0]) for o in dialog.query_one("#add-group", Select)._options]
        assert {"shadow", "root", "sudo", "admin", "bob"}.isdisjoint(options) and "adm (privileged)" in options
        assert app.focused.id == "add-group"
        await pilot.press("enter")                                   # open the list
        await pilot.press(*(["down"] * options.index("adm (privileged)")), "enter")
        assert dialog.query_one("#add-group", Select).value == "adm"
        await pilot.press("tab", "enter")                            # the Add button
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        text = " ".join(str(w.render()) for w in confirm.query(Static))
        assert "Command: sudo -n -- usermod --append --groups adm -- bob" in text
        assert "Current supplementary groups: developers, docker" in text and "read all system logs" in text
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        assert account_sim["calls"] == [("usermod", "--append", "--groups", "adm", "--", "bob")]
        await settle(pilot, view)
        assert by_user(app)["bob"][6] == "adm, developers, docker"     # /etc/group order
        assert app_context.audit.recent(1)[0]["action"] == "user.group_add"


async def test_group_remove_flow(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("g")
        dialog = await wait_for_screen(pilot, app, GroupMembershipDialog)
        dialog.query_one("#remove-group", Select).value = "docker"
        await pilot.click("#remove")
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        assert "gpasswd --delete bob docker" in " ".join(str(w.render()) for w in confirm.query(Static))
        await pilot.press("left", "enter")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        assert account_sim["calls"] == [("gpasswd", "--delete", "bob", "docker")]


async def test_group_dialog_needs_a_choice_and_records_nothing_when_closed(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("g")
        dialog = await wait_for_screen(pilot, app, GroupMembershipDialog)
        await pilot.click("#add")
        await pilot.pause()
        assert "Choose a group" in str(dialog.query_one("#group-error", Static).render())
        await pilot.press("escape")
        await pilot.pause()
        assert len(app.screen_stack) == 1 and app_context.audit.recent() == [] and account_sim["calls"] == []


async def test_group_dialog_with_nothing_to_remove(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "alice")          # alice: sudo + developers
        await pilot.press("g")
        dialog = await wait_for_screen(pilot, app, GroupMembershipDialog)
        removable = [o[1] for o in dialog.query_one("#remove-group", Select)._options if isinstance(o[1], str)]
        assert removable == ["developers"]                           # sudo is not offered here


async def test_cancelling_a_group_change_is_audited(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("g")
        dialog = await wait_for_screen(pilot, app, GroupMembershipDialog)
        dialog.query_one("#add-group", Select).value = "alice"
        await pilot.click("#add")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await pilot.pause()
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"], entry["target"]) == ("user.group_add", "cancelled", "bob (alice)")


async def test_sudo_grant_flow(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("s")
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        text = " ".join(str(w.render()) for w in confirm.query(Static))
        assert "'bob' is not a member of 'sudo'" in text and "usermod --append --groups sudo -- bob" in text
        assert "does not verify the effective sudo privileges" in text
        assert app.focused.id == "cancel"
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        await settle(pilot, view)
        assert "sudo" in by_user(app)["bob"][6]


async def test_sudo_revoke_flow_and_protections(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await select_user(pilot, app, app_context, "alice")
        await pilot.press("s")
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        text = " ".join(str(w.render()) for w in confirm.query(Static))
        assert "'alice' is a member of 'sudo'" in text and "gpasswd --delete alice sudo" in text
        assert "may keep the sudo group" in text
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and account_sim["calls"])
        assert account_sim["calls"] == [("gpasswd", "--delete", "alice", "sudo")]
        await settle(pilot, view)
        table = app.query_one("#users-table", DataTable)
        table.move_cursor(row=[r[0] for r in rows(app, "#users-table")].index("tester"))
        await pilot.press("s")                                       # tester runs PyOctopus (and is now the last admin)
        await wait_until(pilot, lambda: any("Not allowed" == n.title for n in app._notifications))
        assert len(account_sim["calls"]) == 1 and len(app.screen_stack) == 1


async def test_group_and_sudo_need_sudo_and_the_users_tab(app_context, account_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await select_user(pilot, app, app_context, "bob", sudo=False)
        await pilot.press("g", "s")
        await pilot.pause()
        assert sum("needs sudo authentication" in n.message for n in app._notifications) == 2
        app_context.set_sudo_cached(True)
        await pilot.press("right_square_bracket", "g", "s")
        await pilot.pause()
        assert len(app.screen_stack) == 1 and account_sim["calls"] == []


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_group_and_sudo_dialogs_fit_the_terminal(app_context, account_sim, size):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await select_user(pilot, app, app_context, "bob")
        assert "c new p passwd l lock d del g grp s sudo k keys ⏎ info" in "\n".join(screen_lines(app))   # the whole hint line is visible
        await pilot.press("g")
        await wait_for_screen(pilot, app, GroupMembershipDialog)
        await pilot.pause(0.1)
        text = "\n".join(screen_lines(app))
        assert "Add" in text and "Remove" in text and "Cancel" in text
        await pilot.press("escape")
        await pilot.pause()
        await pilot.press("s")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.pause(0.1)
        lines = screen_lines(app)
        text = "\n".join(lines)
        assert "Confirm" in text and "Cancel" in text and "usermod --append --groups sudo -- bob" in text
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)


# ---- Stage 4.6: SSH public keys (the real helper on fake homes; never the real ~/.ssh)

def keys_path(ssh_sim, user="bob"):
    return ssh_sim["home"](user) / ".ssh" / "authorized_keys"


async def test_add_key_flow_with_the_keyboard(app_context, account_sim, ssh_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("k")
        keys = await wait_for_screen(pilot, app, SSHKeysDialog)
        assert "no authorized_keys file yet" in dialog_text(app)
        assert keys.query_one("#remove", Button).disabled
        await pilot.press("a")
        await wait_for_screen(pilot, app, AddSSHKeyDialog)
        app.screen.query_one("#new-key", Input).value = ED25519_KEY      # a paste
        await pilot.press("enter")
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        text = " ".join(str(w.render()) for w in confirm.query(Static))
        assert f"Fingerprint: {ED25519_FP}" in text and "Comment: pyoctopus-test" in text
        assert "Command: sudo -n -u bob -- python3 -I -S -c" in text and "authorized_keys helper" in text
        assert "created with mode 0700" in text
        await pilot.press("y")
        await wait_until(pilot, lambda: not view._account_busy and keys_path(ssh_sim).exists())
        assert keys_path(ssh_sim).read_text() == ED25519_KEY + "\n"
        assert any("user.ssh_key_add bob: done." in n.message for n in app._notifications)
        assert app_context.audit.recent(1)[0]["action"] == "user.ssh_key_add"


async def test_remove_key_flow(app_context, account_sim, ssh_sim):
    path = keys_path(ssh_sim)
    path.parent.mkdir(mode=0o700)
    path.write_text(ED25519_KEY + "\n" + ECDSA_KEY + "\n")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await select_user(pilot, app, app_context, "bob")
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        assert "2 key(s)" in dialog_text(app)
        await pilot.press("down", "enter", "d")                      # Enter alone does nothing
        confirm = await wait_for_screen(pilot, app, ConfirmDialog)
        assert ECDSA_FP in " ".join(str(w.render()) for w in confirm.query(Static))
        assert app.focused.id == "cancel"
        await pilot.press("left", "enter")
        await wait_until(pilot, lambda: not view._account_busy and ECDSA_KEY not in path.read_text())
        assert path.read_text() == ED25519_KEY + "\n"


async def test_invalid_key_is_refused_in_the_dialog(app_context, account_sim, ssh_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        await pilot.press("a")
        dialog = await wait_for_screen(pilot, app, AddSSHKeyDialog)
        for text, reason in (("-----BEGIN OPENSSH PRIVATE KEY-----", "PRIVATE"),
                             ('command="sh" ' + ED25519_KEY, "options")):
            dialog.query_one("#new-key", Input).value = text
            await pilot.press("enter")
            assert isinstance(app.screen, AddSSHKeyDialog) and reason in str(dialog.query_one("#key-error").render())
        assert [c[1] for c in ssh_sim["helper_calls"]] == ["list"]   # nothing planned or run


async def test_duplicate_key_reopens_the_dialog_with_the_reason(app_context, account_sim, ssh_sim):
    path = keys_path(ssh_sim)
    path.parent.mkdir(mode=0o700)
    path.write_text(ED25519_KEY + "\n")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        await pilot.press("a")
        await wait_for_screen(pilot, app, AddSSHKeyDialog)
        app.screen.query_one("#new-key", Input).value = ED25519_KEY
        await pilot.press("enter")
        await wait_until(pilot, lambda: isinstance(app.screen, AddSSHKeyDialog)
                         and "already authorized" in str(app.screen.query_one("#key-error").render()))
        assert app.screen.query_one("#new-key", Input).value == ED25519_KEY


async def test_own_key_removal_is_refused_and_cancel_is_audited(app_context, account_sim, ssh_sim):
    for user in ("tester", "bob"):
        path = keys_path(ssh_sim, user)
        path.parent.mkdir(mode=0o700)
        path.write_text(ED25519_KEY + "\n")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await select_user(pilot, app, app_context, "tester")
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        await pilot.press("d")
        await wait_until(pilot, lambda: any("running this PyOctopus session" in n.message for n in app._notifications))
        table = app.query_one("#users-table", DataTable)
        table.move_cursor(row=[r[0] for r in rows(app, "#users-table")].index("bob"))
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        await pilot.press("d")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.press("n")
        await pilot.pause()
        entry = app_context.audit.recent(1)[0]
        assert (entry["action"], entry["outcome"]) == ("user.ssh_key_remove", "cancelled")
        assert keys_path(ssh_sim).read_text() == ED25519_KEY + "\n"


async def test_key_dialogs_need_sudo_and_report_unreadable_files(app_context, account_sim, ssh_sim, tmp_path):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await select_user(pilot, app, app_context, "bob", sudo=False)
        await pilot.press("k")
        await pilot.pause()
        assert any("needs sudo authentication" in n.message for n in app._notifications)
        app_context.set_sudo_cached(True)
        (ssh_sim["home"]("bob") / ".ssh").symlink_to(tmp_path)
        await pilot.press("k")
        await wait_until(pilot, lambda: any("could not be read" in n.message and "symlink" in n.message
                                            for n in app._notifications))
        assert len(app.screen_stack) == 1


async def test_closing_the_key_dialogs_records_nothing(app_context, account_sim, ssh_sim):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        await pilot.click("#add")
        await wait_for_screen(pilot, app, AddSSHKeyDialog)
        await pilot.click("#cancel")
        await pilot.pause()
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        await pilot.click("#close")
        await pilot.pause()
        assert len(app.screen_stack) == 1 and app_context.audit.recent() == []


async def test_key_list_shows_notes_for_a_non_default_key_file(app_context, account_sim, ssh_sim):
    ssh_sim["sshd"] = "authorizedkeysfile /etc/ssh/keys/%u\n"
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        assert "not the default" in dialog_text(app)


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_key_dialogs_fit_the_terminal(app_context, account_sim, ssh_sim, size):
    path = keys_path(ssh_sim)
    path.parent.mkdir(mode=0o700)
    path.write_text(ED25519_KEY + "\n" + 'from="10.0.0.1" ' + ECDSA_KEY + "\n")
    path.chmod(0o664)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await select_user(pilot, app, app_context, "bob")
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        await pilot.pause(0.1)
        text = "\n".join(screen_lines(app))
        assert "Add (a)" in text and "Remove (d)" in text and "Close" in text and "(options)" in text
        await pilot.press("d")
        await wait_for_screen(pilot, app, ConfirmDialog)
        await pilot.pause(0.1)
        lines = screen_lines(app)
        text = "\n".join(lines)
        assert "Confirm" in text and "Cancel" in text and "authorized_keys helper" in text
        assert len(lines) == size[1] and all(len(line) <= size[0] for line in lines)
        await pilot.press("escape")
        await pilot.pause()
        await pilot.press("k")
        await wait_for_screen(pilot, app, SSHKeysDialog)
        await pilot.press("a")
        await wait_for_screen(pilot, app, AddSSHKeyDialog)
        await pilot.pause(0.1)
        text = "\n".join(screen_lines(app))
        assert "Next" in text and "Cancel" in text and "Paste ONE public key" in text
