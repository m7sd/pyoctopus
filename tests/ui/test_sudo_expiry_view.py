"""sudo expiring while PyOctopus runs (header, notification, User & Access data), and the read-only
Effective permissions section of the user details. FakeRunner only: nothing runs sudo."""

import asyncio
from dataclasses import replace

from textual.widgets import DataTable, Static

from pyoctopus.app import SUDO_EXPIRED, PyOctopusApp
from pyoctopus.core.results import CommandResult, Outcome
from pyoctopus.ui.screens.users import AccountsView, UserDetailsScreen, _capabilities_text
from tests.ui.test_users_view import by_user, open_accounts, script_privileged, settle
from tests.ui.test_users_view import SIZE
from tests.unit.test_sudo_expiry import CLASSIC, EXPIRED_RS

UFW = ["ufw", "status"]                     # the live firewall read (Dashboard, Firewall)
AUTHENTICATED = "Privilege: user + sudo authenticated"
NOT_AUTHENTICATED = "Privilege: user (sudo not authenticated)"


def banner(app):
    return str(app.query_one("#banner", Static).render())


def messages(app):
    return [n.message for n in app._notifications]


async def wait_until(pilot, condition, tries=80):
    for _ in range(tries):
        await pilot.pause(0.05)
        if condition():
            return
    raise AssertionError("condition not met")


def expire(fake_runner, argv=UFW):
    fake_runner.script(argv, stderr=EXPIRED_RS, returncode=1, outcome=Outcome.DENIED)


def script_list(fake_runner, user, *, stdout="", stderr="", returncode=0, outcome=Outcome.SUCCESS):
    fake_runner.responses[("sudo", "-l", "-U", user)] = CommandResult(
        ("sudo", "-l", "-U", user), returncode, stdout, stderr, 1, outcome)


# ---------------------------------------------------------------- 1. sudo expires

async def test_a_refusal_in_a_worker_thread_updates_the_header(app_context, fake_runner):
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        assert AUTHENTICATED in banner(app)
        expire(fake_runner)
        result = await asyncio.to_thread(fake_runner.run, UFW, privileged=True)       # as a view's worker does
        assert result.outcome is Outcome.DENIED
        await wait_until(pilot, lambda: NOT_AUTHENTICATED in banner(app))
        assert not app_context.sudo_available
        await wait_until(pilot, lambda: SUDO_EXPIRED in messages(app))
        assert messages(app).count(SUDO_EXPIRED) == 1
        await asyncio.to_thread(fake_runner.run, UFW, privileged=True)                # already expired
        await pilot.pause(0.2)
        assert messages(app).count(SUDO_EXPIRED) == 1


async def test_a_refusal_on_the_ui_thread_updates_the_header(app_context, fake_runner):
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        expire(fake_runner)
        fake_runner.run(UFW, privileged=True)
        await wait_until(pilot, lambda: NOT_AUTHENTICATED in banner(app) and SUDO_EXPIRED in messages(app))


async def test_authenticating_again_after_expiry(app_context, fake_runner, monkeypatch):
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        monkeypatch.setattr(app, "suspend", _no_suspend)
        expire(fake_runner)
        fake_runner.run(UFW, privileged=True)
        await wait_until(pilot, lambda: NOT_AUTHENTICATED in banner(app))
        fake_runner.responses.pop(tuple(UFW))
        await pilot.press("a")
        await wait_until(pilot, lambda: AUTHENTICATED in banner(app))
        assert "sudo credentials cached." in messages(app)


async def test_a_failed_authentication_is_not_reported_as_an_expiry(app_context, fake_runner, monkeypatch):
    app_context.set_sudo_cached(True)                        # stale: the header still says authenticated
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        monkeypatch.setattr(app, "suspend", _no_suspend)
        expire(fake_runner, ["true"])                         # the check after 'sudo -v' is refused
        await pilot.press("a")
        await wait_until(pilot, lambda: "sudo authentication failed." in messages(app))
        await pilot.pause(0.2)
        assert SUDO_EXPIRED not in messages(app) and NOT_AUTHENTICATED in banner(app)


async def test_an_expiry_already_handled_by_authentication_is_not_repeated(app_context, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        app.sudo_expired()                                    # e.g. scheduled while 'a' succeeded
        app_context.set_sudo_cached(True)
        app.sudo_expired()
        await pilot.pause(0.1)
        assert SUDO_EXPIRED in messages(app)                   # the first: sudo really was unavailable
        assert messages(app).count(SUDO_EXPIRED) == 1          # the second: authenticated again meanwhile


async def test_expiry_drops_password_and_expiry_values_at_once(app_context, fake_runner):
    script_privileged(fake_runner)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_accounts(pilot, app)
        assert by_user(app)["alice"][3:5] == ["locked", "expired 1970-01-02"]
        expire(fake_runner)
        fake_runner.run(UFW, privileged=True)
        await wait_until(pilot, lambda: by_user(app)["alice"][3:5] == ["needs sudo", "needs sudo"])
        await settle(pilot, view)
        assert by_user(app)["alice"][3:5] == ["needs sudo", "needs sudo"]
        status = str(app.query_one("#acct-status", Static).render())
        assert "Password state needs sudo authentication (press 'a')." in status
        app.query_one("#users-table", DataTable).focus()
        await pilot.press("down", "enter")                                             # alice
        text = str(app.screen.query_one("#details-text").render())
        assert "Account state: unknown" in text and "Sudo rules: needs sudo (press 'a')" in text


async def test_reads_that_raced_with_the_expiry_are_not_shown(app_context, fake_runner):
    script_privileged(fake_runner)
    expire(fake_runner, ["chage", "--list", "--", "alice"])        # sudo expires in the middle of the read
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        view = await open_accounts(pilot, app)
        await wait_until(pilot, lambda: NOT_AUTHENTICATED in banner(app))
        await settle(pilot, view)
        assert {r[3] for r in by_user(app).values()} == {"needs sudo"}       # not "usable", not "unavailable"
        assert view._privileged_sudo is False


async def test_a_hidden_users_view_rereads_when_shown(app_context, fake_runner):
    script_privileged(fake_runner)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_accounts(pilot, app)
        await pilot.press("escape", "1")                                       # Dashboard: Users hidden
        expire(fake_runner)
        fake_runner.run(UFW, privileged=True)
        await wait_until(pilot, lambda: NOT_AUTHENTICATED in banner(app))
        view = await open_accounts(pilot, app)
        assert by_user(app)["alice"][3] == "needs sudo" and view._privileged_sudo is False


# ---------------------------------------------------------------- 2. Effective permissions

async def open_details(pilot, app, presses):
    app.query_one("#users-table", DataTable).focus()
    await pilot.press(*presses, "enter")
    assert isinstance(app.screen, UserDetailsScreen)
    return app.screen


def details(app):
    return str(app.screen.query_one("#details-text").render())


async def test_verified_sudo_rules_with_sudo(app_context, fake_runner):
    script_privileged(fake_runner)
    script_list(fake_runner, "alice", stdout=CLASSIC)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        screen = await open_details(pilot, app, ["down"])                                # alice
        await wait_until(pilot, lambda: screen.sudo_rules is not None)
        text = details(app)
        assert "Effective permissions" in text and "verified with sudo -l" in text
        assert "• (ALL : ALL) ALL  (any command as any user: full administrator)" in text
        assert "• (root) NOPASSWD: /usr/bin/systemctl restart nginx.service  (without a password)" in text
        assert "• sudo: may use sudo through the default rule" in text
        assert "Can authenticate: no: the account has expired" in text
        assert (("sudo", "-l", "-U", "alice"), True) in fake_runner.calls


async def test_sudo_rules_without_sudo_are_not_read(app_context, fake_runner):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        screen = await open_details(pilot, app, ["down", "down"])                       # bob
        text = details(app)
        assert "Sudo rules: needs sudo (press 'a')" in text
        assert "• docker: controls Docker: equivalent to root" in text
        assert "Can authenticate: unknown: the password and expiry state need sudo (press 'a')" in text
        assert screen.sudo_rules.error == "needs sudo (press 'a')"
        assert not [c for c in fake_runner.calls if c[0][0] == "sudo"]


async def test_reading_shows_progress_then_the_answer(app_context, fake_runner, monkeypatch):
    script_privileged(fake_runner)
    script_list(fake_runner, "bob", stderr="sudo: User bob is not allowed to run sudo on h.\n", returncode=1,
                outcome=Outcome.FAILURE)
    gate = asyncio.Event()
    original = fake_runner.list_sudo_rules
    loop = asyncio.get_running_loop()

    def slow(user):
        asyncio.run_coroutine_threadsafe(gate.wait(), loop).result(timeout=5)
        return original(user)
    monkeypatch.setattr(fake_runner, "list_sudo_rules", slow)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        screen = await open_details(pilot, app, ["down", "down"])                       # bob
        assert "Sudo rules: reading…" in details(app)
        gate.set()
        await wait_until(pilot, lambda: screen.sudo_rules is not None)
        text = details(app)
        assert "Sudo rules: none: sudo refuses this account on this host" in text
        assert "Can authenticate: no password is set" in text


async def test_a_read_refused_for_expired_credentials(app_context, fake_runner):
    script_privileged(fake_runner)
    script_list(fake_runner, "tester", stderr=EXPIRED_RS, returncode=1, outcome=Outcome.DENIED)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await open_accounts(pilot, app)
        screen = await open_details(pilot, app, [])                                     # tester
        await wait_until(pilot, lambda: screen.sudo_rules is not None)
        assert "sudo credentials expired: press 'a', then open the details again." in details(app)
        await wait_until(pilot, lambda: NOT_AUTHENTICATED in banner(app) and SUDO_EXPIRED in messages(app))


async def test_a_crashing_read_is_shown_not_raised(app_context, fake_runner, monkeypatch):
    script_privileged(fake_runner)

    def boom(user):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(fake_runner, "list_sudo_rules", boom)
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        screen = await open_details(pilot, app, [])
        await wait_until(pilot, lambda: screen.sudo_rules is not None)
        assert "reading the sudo rules failed: unexpected" in details(app)


async def test_odd_listings_and_states(app_context, fake_runner):
    script_privileged(fake_runner)
    fake_runner.script(["passwd", "--status", "--all"], stdout="root L x\ntester P x\nalice L x\nbob NP x\n")
    fake_runner.script(["chage", "--list", "--", "alice"], stdout="Account expires\t: never\n")
    script_list(fake_runner, "alice", stdout="User alice may run the following commands on h:\n")
    script_list(fake_runner, "tester", stdout="User tester may run the following commands on h:\n"
                                              "    (ALL) NOPASSWD: ALL\n    (bob) /bin/ls \x1b[31mred\n")
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        await open_accounts(pilot, app)
        screen = await open_details(pilot, app, ["down"])                                # alice
        await wait_until(pilot, lambda: screen.sudo_rules is not None)
        text = details(app)
        assert "Sudo rules: allowed, but sudo listed no rules" in text
        assert "Can authenticate: not with a password: it is locked" in text
        await pilot.press("escape")
        screen = await open_details(pilot, app, ["up"])                                  # tester
        await wait_until(pilot, lambda: screen.sudo_rules is not None)
        text = details(app)
        assert "(ALL) NOPASSWD: ALL  (any command as any user: full administrator)" in text
        assert "\x1b" not in text and "(bob) /bin/ls" in text                            # sanitised
        assert "Can authenticate: yes: its password works" in text
        assert "• adm: reads the system logs in /var/log" in text            # the fake tester is in adm
        assert str(_capabilities_text(("tester", "users"))) == "none of the sensitive groups"


async def test_unreadable_state_and_nologin_shells(app_context, fake_runner):
    fake_runner.script(["passwd", "--status", "--all"], stdout="root L x\ntester P x\nalice ? x\nbob P x\n")
    fake_runner.script(["chage", "--list", "--", "tester"], stdout="Account expires\t: never\n")
    app_context.set_sudo_cached(True)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=SIZE) as pilot:
        view = await open_accounts(pilot, app)
        view_user = view.snapshot.user("tester")
        rendered = view._authentication_note(replace(view_user, shell="/usr/sbin/nologin"), "usable", "never")
        assert str(rendered) == ("yes: its password works for logins, su and sudo; its login shell is "
                                 "/usr/sbin/nologin, so interactive logins end at once")
        assert str(view._authentication_note(view_user, "unrecognised", "never")).startswith("unknown: the password")
        assert str(view._authentication_note(view_user, "usable", "not read")).startswith("unknown: the password")
        assert isinstance(app.query_one(AccountsView), AccountsView)


class _no_suspend:
    """A stand-in for App.suspend(): the TUI is not suspended in tests."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False
