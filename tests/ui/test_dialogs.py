from textual.app import App
from textual.widgets import Input, Static

from pyoctopus.core.errors import ValidationError
from pyoctopus.core.validators import validate_username
from pyoctopus.ui.errors import guarded
from pyoctopus.ui.widgets.dialogs import ConfirmDialog, ErrorDialog, InputDialog


class Host(App):
    def __init__(self):
        super().__init__()
        self.results = []

    def ask(self, screen):
        self.push_screen(screen, self.results.append)


async def test_confirm_defaults_to_cancel_and_shows_command():
    app = Host()
    async with app.run_test() as pilot:
        app.ask(ConfirmDialog("Delete user", "Delete [b]bob[/b]?", command=["userdel", "bob"]))
        await pilot.pause()
        texts = [str(s.render()) for s in app.screen.query(Static)]
        assert "Delete [b]bob[/b]?" in texts
        assert "Command: userdel bob" in texts
        await pilot.press("enter")
        assert app.results == [False]


async def test_confirm_with_y():
    app = Host()
    async with app.run_test() as pilot:
        app.ask(ConfirmDialog("t", "m"))
        await pilot.pause()
        await pilot.press("y")
        assert app.results == [True]


async def test_input_validator_blocks_invalid_value():
    app = Host()
    async with app.run_test() as pilot:
        app.ask(InputDialog("New user", "Username:", validator=validate_username))
        await pilot.pause()
        app.screen.query_one("#value", Input).value = "-o"
        await pilot.press("enter")
        assert app.results == []
        assert "Invalid username" in str(app.screen.query_one("#error", Static).render())
        app.screen.query_one("#value", Input).value = "alice"
        await pilot.press("enter")
        assert app.results == ["alice"]


async def test_input_escape_returns_none():
    app = Host()
    async with app.run_test() as pilot:
        app.ask(InputDialog("t", "p"))
        await pilot.pause()
        await pilot.press("escape")
        assert app.results == [None]


class GuardedApp(App):
    @guarded
    def action_expected(self):
        raise ValidationError("bad input")

    @guarded
    def action_unexpected(self):
        raise KeyError("oops")


async def test_guarded_expected_error_becomes_notification():
    app = GuardedApp()
    async with app.run_test(notifications=True) as pilot:
        app.action_expected()
        await pilot.pause()
        assert [n.message for n in app._notifications] == ["bad input"]
        assert not isinstance(app.screen, ErrorDialog)


async def test_guarded_unexpected_error_opens_dialog():
    app = GuardedApp()
    async with app.run_test() as pilot:
        app.action_unexpected()
        await pilot.pause()
        assert isinstance(app.screen, ErrorDialog)
