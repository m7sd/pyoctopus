"""Regression tests: untrusted strings must not reach the terminal as control or bidi-override characters.

Found in the Stage 3 review: a process named "x\\x1b]0;TITLE\\x07" sent a real
OSC escape sequence to the terminal, because Rich/Textual pass ESC through.
Textual's SVG screenshot preserves those characters, so it is used as the oracle.
"""

import re
from types import SimpleNamespace as NS

from textual.widgets import DataTable, Static

from pyoctopus.app import PyOctopusApp
from pyoctopus.ui.screens.dashboard import DashboardView
from pyoctopus.ui.widgets.dialogs import ConfirmDialog
from tests.ui.test_dashboard import wait_for_refresh
from tests.ui.test_monitoring_view import open_tab, select_process

UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
OSC = "\x1b]0;PWNED\x07"
CLEAR = "\x1b[2J"
RLO = "\u202e"


def assert_terminal_safe(app, where):
    found = sorted({hex(ord(c)) for c in UNSAFE.findall(app.export_screenshot())})
    assert found == [], f"unsafe characters reached the screen on {where}: {found}"


def hostile_fakes(fake_ps, fake_runner):
    fake_ps.add_process(4000, name=f"evil{OSC}{CLEAR}", username=f"mal{RLO}lory", uid=1000, cpu=99.0,
                        create_time=4000.0)
    fake_ps.if_addrs[f"eth{CLEAR}"] = [NS(family=2, address="198.51.100.7")]
    fake_ps.partitions.append(NS(device=f"/dev/sdz{OSC}", mountpoint=f"/mnt/{RLO}gpj.exe", fstype="ext4"))
    fake_ps.usage[f"/mnt/{RLO}gpj.exe"] = NS(total=100, used=99, free=1, percent=99.0)
    fake_ps.conns.append(NS(family=2, type=1, laddr=("0.0.0.0", 8080), raddr=(), status="LISTEN", pid=4000))
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"],
                       stdout='[{"session":"1","uid":1000,"user":"bob\\u001b[2J","tty":"pts/0\\u202e","class":"user"}]')


async def test_every_screen_is_free_of_control_characters(app_context, fake_ps, fake_runner):
    hostile_fakes(fake_ps, fake_runner)
    app_context.audit.record_cancelled(module="monitoring", action="process.terminate",
                                       target=f"4000 (evil{OSC})")
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(160, 60), notifications=True) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView))
        assert "evil\\x1b]0;PWNED\\x07" in " ".join(
            str(c) for i in range(app.query_one("#dash-audit", DataTable).row_count)
            for c in app.query_one("#dash-audit", DataTable).get_row_at(i))
        assert_terminal_safe(app, "dashboard")
        for tab in ("disks", "network", "connections", "processes", "sessions"):
            await open_tab(pilot, app, tab)
            assert_terminal_safe(app, f"monitoring/{tab}")


async def test_process_names_are_shown_with_visible_escapes(app_context, fake_ps, fake_runner):
    hostile_fakes(fake_ps, fake_runner)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(160, 60)) as pilot:
        await open_tab(pilot, app, "processes")
        table = app.query_one("#processes-table", DataTable)
        names = [str(table.get_row_at(i)[1]) for i in range(table.row_count)]
        assert "evil\\x1b]0;PWNED\\x07\\x1b[2J" in names
        users = [str(table.get_row_at(i)[2]) for i in range(table.row_count)]
        assert "mal\\u202elory" in users


async def test_confirmation_dialog_cannot_be_spoofed_by_process_name(app_context, fake_ps):
    fake_ps.add_process(4100, name="x\nCommand: echo harmless\n" + OSC, uid=1000, create_time=4100.0)
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(160, 60)) as pilot:
        await select_process(pilot, app, 4100)
        await pilot.press("t")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmDialog)
        message = str(app.screen.query(Static)[1].render())
        assert "\nCommand:" not in message
        assert "x\\x0aCommand: echo harmless\\x0a\\x1b]0;PWNED\\x07" in message
        assert_terminal_safe(app, "confirm dialog")
        await pilot.press("n")


async def test_notifications_are_sanitised(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(120, 40), notifications=True) as pilot:
        app.notify(f"Process evil{OSC} exited\nsecond line", title=f"t{RLO}")
        await pilot.pause()
        note = list(app._notifications)[-1]
        assert note.message == "Process evil\\x1b]0;PWNED\\x07 exited\nsecond line"
        assert note.title == "t\\u202e"
        assert_terminal_safe(app, "notification")
