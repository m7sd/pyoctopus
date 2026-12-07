"""Regression: every live view must apply each refresh result exactly once.

Six views overrode on_worker_state_changed for their own action worker and passed every other
worker to super().on_worker_state_changed(). Textual already calls the handler of every class in
the MRO, LiveRefresh's included, so each refresh result was applied twice: the view was redrawn
twice and System Monitoring showed every threshold-alert pop-up twice.
"""

import pytest

from pyoctopus.app import PyOctopusApp
from pyoctopus.ui.screens.audit import AuditView
from pyoctopus.ui.screens.dashboard import DashboardView
from pyoctopus.ui.screens.firewall import FirewallView
from pyoctopus.ui.screens.monitoring import MonitoringView
from pyoctopus.ui.screens.security import SecurityView
from pyoctopus.ui.screens.services import ServicesView
from pyoctopus.ui.screens.users import AccountsView

VIEWS = [("1", DashboardView), ("2", MonitoringView), ("3", AccountsView), ("4", ServicesView),
         ("5", FirewallView), ("6", SecurityView), ("7", AuditView)]


@pytest.mark.parametrize(("key", "view_class"), VIEWS, ids=[cls.__name__ for _, cls in VIEWS])
async def test_each_refresh_result_is_applied_once(app_context, monkeypatch, key, view_class):
    applied = []                                   # keeps the results alive, so their ids stay unique
    real_apply = view_class.apply

    def counting_apply(self, data):
        applied.append(data)
        return real_apply(self, data)

    monkeypatch.setattr(view_class, "apply", counting_apply)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50)) as pilot:
        await pilot.press(key)
        view = app.query_one(view_class)
        target = view.refresh_runs + 3
        for _ in range(100):
            await pilot.pause(0.05)
            if view.refresh_runs >= target and not view._refresh_busy:
                break
        await pilot.pause(0.1)
    assert applied, f"{view_class.__name__} never refreshed"
    ids = [id(data) for data in applied]
    assert len(ids) == len(set(ids)), f"{view_class.__name__} applied a refresh result more than once"


async def test_action_workers_are_still_handled_by_the_view(app_context, fake_ps):
    """The views still handle their own action workers (here: Monitoring's process termination)."""
    from pyoctopus.core.results import ActionResult

    app = PyOctopusApp(app_context)
    async with app.run_test(size=(140, 50), notifications=True) as pilot:
        await pilot.press("2")
        view = app.query_one(MonitoringView)
        view._terminating = True
        view.run_worker(lambda: ActionResult(True, "Process 1234 terminated."),
                        name="terminate-process", group="terminate-process", thread=True)
        for _ in range(40):
            await pilot.pause(0.05)
            if not view._terminating:
                break
        assert view._terminating is False
        assert any("1234 terminated" in n.message for n in app._notifications)
