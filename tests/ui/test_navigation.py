from textual.widgets import ContentSwitcher, ListView, Static

from pyoctopus.app import LIVE_VIEWS, PyOctopusApp
from pyoctopus.core.results import Outcome
from pyoctopus.ui.modules import MODULES
from pyoctopus.ui.screens.placeholder import ModulePlaceholder


async def test_starts_on_dashboard_with_banner(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test() as pilot:
        assert app.current_module == "dashboard"
        banner = str(app.query_one("#banner", Static).render())
        assert "Host: testhost" in banner and "User: tester" in banner
        assert "sudo not authenticated" in banner


async def test_number_keys_switch_between_all_seven_modules(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test() as pilot:
        for module in reversed(MODULES):
            await pilot.press(module.key)
            assert app.current_module == module.id
            assert app.query_one("#nav", ListView).index == MODULES.index(module)


async def test_sidebar_selection_switches_module(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test() as pilot:
        app.query_one("#nav", ListView).focus()
        await pilot.press("down", "down", "enter")
        assert app.current_module == MODULES[2].id


async def test_placeholders_say_not_implemented(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test():
        switcher = app.query_one("#content", ContentSwitcher)
        for module in MODULES:
            if module.id in LIVE_VIEWS:
                assert not isinstance(switcher.get_child_by_id(module.id), ModulePlaceholder)
                continue
            panel = switcher.get_child_by_id(module.id)
            text = " ".join(str(s.render()) for s in panel.query(Static))
            assert "Not yet implemented" in text
            assert f"Module {module.key} · {module.title}" in text
            assert (f"development Stage {module.stage}" if module.stage else "a later development stage") in text


async def test_quit(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test() as pilot:
        await pilot.press("q")
    assert app.return_code == 0


async def test_authenticate_records_audit_entry(app_context, fake_runner, monkeypatch):
    from contextlib import contextmanager

    @contextmanager
    def fake_suspend():
        yield

    app = PyOctopusApp(app_context)
    async with app.run_test() as pilot:
        monkeypatch.setattr(app, "suspend", fake_suspend)
        await pilot.press("a")
        [entry] = app_context.audit.recent()
        assert entry["action"] == "session.sudo_authenticate"
        assert entry["outcome"] == Outcome.SUCCESS
        assert app_context.privileges.sudo_cached
        assert "sudo authenticated" in str(app.query_one("#banner", Static).render())


async def test_failed_authentication_is_denied(app_context, fake_runner, monkeypatch):
    from contextlib import contextmanager

    fake_runner.sudo_refresh_ok = False

    @contextmanager
    def fake_suspend():
        yield

    app = PyOctopusApp(app_context)
    async with app.run_test() as pilot:
        monkeypatch.setattr(app, "suspend", fake_suspend)
        await pilot.press("a")
        assert app_context.audit.recent()[0]["outcome"] == "denied"
        assert not app_context.privileges.sudo_cached


async def test_authenticate_without_suspend_support_is_error(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test() as pilot:
        await pilot.press("a")
        entry = app_context.audit.recent()[0]
        assert entry["outcome"] == "error"
        assert "not supported" in entry["message"]
