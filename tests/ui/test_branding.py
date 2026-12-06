"""Branding and layout at common terminal sizes (80x24 console/SSH, 120x40)."""

import pytest
from textual.screen import Screen
from textual.widgets import DataTable

from pyoctopus.app import PyOctopusApp
from pyoctopus.ui.modules import MODULES
from pyoctopus.ui.screens.dashboard import DashboardView
from pyoctopus.ui.screens.monitoring import MonitoringView
from pyoctopus.ui.widgets.brand import NAME, TAGLINE, wordmark_lines, wordmark_text
from pyoctopus.ui.widgets.dialogs import ConfirmDialog
from pyoctopus.ui.widgets.help import HelpScreen
from tests.ui.test_dashboard import wait_for_refresh

CONSOLE_SAFE = set(" █▀▄")


def screen_lines(app):
    """The screen as plain text, line by line. Uses Textual's compositor (textual is pinned to 8.2.x)."""
    return [strip.text for strip in app.screen._compositor.render_strips()]


def screen_text(app):
    return "\n".join(screen_lines(app))


async def footer_line(pilot, app):
    """The bottom line once the footer has drawn its keys (it composes them shortly after start-up
    and after focus changes); returns the last line seen if it never contains them."""
    for _ in range(40):
        last = screen_lines(app)[-1]
        if last.strip():
            return last
        await pilot.pause(0.05)
    return last


def test_wordmark_fits_80_columns_and_uses_console_safe_characters():
    lines = wordmark_lines()
    assert len(lines) == 3
    assert max(len(line) for line in lines) <= 44     # content area at 80 columns is 48+ wide
    assert set("".join(lines)) <= CONSOLE_SAFE
    assert wordmark_text().plain.split("\n") == lines


async def test_opens_directly_on_a_usable_dashboard(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(120, 40)) as pilot:
        assert len(app.screen_stack) == 1 and type(app.screen) is Screen   # no splash screen
        assert app.current_module == "dashboard"
        await wait_for_refresh(pilot, app.query_one(DashboardView), runs=1)
        assert "25.0%" in screen_text(app)


async def test_header_names_the_product(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(120, 40)):
        assert app.title == NAME and TAGLINE in app.sub_title
        assert f"{NAME} — {TAGLINE}" in screen_lines(app)[0]


async def test_full_wordmark_on_a_tall_terminal(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        text = screen_text(app)
        assert all(line.strip() in text for line in wordmark_lines())
        assert TAGLINE in text
        assert not app.query_one("#brand-line").display


async def test_one_line_title_on_80x24(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(80, 24)) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView), runs=1)
        text = screen_text(app)
        assert wordmark_lines()[1] not in text
        assert f"{NAME}  {TAGLINE}" in text
        assert "CPU" in text and "25.0%" in text       # data is visible without scrolling


async def test_wordmark_appears_when_the_terminal_grows(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.resize_terminal(120, 40)
        await pilot.pause()
        assert wordmark_lines()[1].strip() in screen_text(app)


async def test_name_stays_visible_in_every_module(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(80, 24)) as pilot:
        for module in MODULES:
            await pilot.press(module.key)
            assert NAME in screen_lines(app)[0], module.id


@pytest.mark.parametrize("size", [(80, 24), (120, 40)])
async def test_screens_are_readable_at_common_sizes(app_context, fake_ps, size):
    fake_ps.add_process(4321, name="nginx", username="www-data", uid=33, create_time=6000.0)
    width, height = size
    app = PyOctopusApp(app_context)
    async with app.run_test(size=size) as pilot:
        await wait_for_refresh(pilot, app.query_one(DashboardView), runs=1)
        lines = screen_lines(app)
        assert len(lines) == height and all(len(line) <= width for line in lines)
        assert "q Quit" in await footer_line(pilot, app)

        await pilot.press("2", "slash", *"nginx", "enter")
        await wait_for_refresh(pilot, app.query_one(MonitoringView), runs=1)
        text = screen_text(app)
        assert "nginx" in text and "www-data" in text
        assert "q Quit" in await footer_line(pilot, app)   # the footer is not truncated

        table = app.query_one("#processes-table", DataTable)
        assert str(table.get_row_at(table.cursor_row)[0]) == "4321"
        await pilot.press("t")
        assert isinstance(app.screen, ConfirmDialog)
        text = screen_text(app)
        assert "Command: sudo -n -- kill -s TERM 4321" in text   # the exact command is shown in full
        assert "Terminate" in text and "Cancel" in text
        await pilot.press("escape", "question_mark")
        assert isinstance(app.screen, HelpScreen)
        assert "keyboard shortcuts" in screen_text(app) and "Close" in screen_text(app)


async def test_dashboard_tiles_use_two_columns_on_narrow_terminals(app_context):
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        assert app.query_one("#dash-tiles").styles.grid_size_columns == 2
        await pilot.resize_terminal(120, 40)
        await pilot.pause()
        assert app.query_one("#dash-tiles").styles.grid_size_columns == 3


# ---- logo colour presets (click the logo, or "Cycle logo colors" in Ctrl+P)

def _span_colors(text):
    """The colour of each span as #rrggbb: a Rich Text says "bold #f2c14e", a rendered Static
    "rgb(242,193,78) bold"."""
    from rich.color import Color
    colors = []
    for span in text.spans:
        tokens = [t for t in str(span.style).replace(", ", ",").split() if t not in ("bold", "italic")]
        colors += [Color.parse(token).triplet.hex for token in tokens]
    return colors


def test_presets_are_distinct_two_tone_pairs():
    from pyoctopus.ui.widgets.brand import DEFAULT_PRESET, LOGO_PRESETS, title_line
    assert DEFAULT_PRESET is LOGO_PRESETS[0] and DEFAULT_PRESET.name == "Gold & Cyan"
    assert 4 <= len(LOGO_PRESETS) <= 5 and len({p.name for p in LOGO_PRESETS}) == len(LOGO_PRESETS)
    assert all(p.first != p.rest for p in LOGO_PRESETS)
    for preset in LOGO_PRESETS:
        text = wordmark_text(preset)
        assert text.plain.split("\n") == wordmark_lines()                    # same letters, new colours
        assert set(_span_colors(text)) == {preset.first, preset.rest}
        assert _span_colors(title_line(preset))[:2] == [preset.first, preset.rest]


async def test_logo_cycles_presets_without_touching_the_footer(app_context):
    from textual.app import SystemCommand
    from pyoctopus.ui.widgets.brand import LOGO_PRESETS, BrandHeader
    from tests.ui.test_keyboard import shown_keys
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(120, 40), notifications=True) as pilot:
        brand = app.query_one(BrandHeader)
        footer, keys, bindings = await footer_line(pilot, app), shown_keys(app), dict(app._bindings.key_to_bindings)
        assert brand.preset is LOGO_PRESETS[0]
        seen = []
        for _ in LOGO_PRESETS:                                     # a full cycle by clicking the logo
            await pilot.click("#brand-wordmark")
            seen.append(brand.preset)
            # checked at once: each notification disappears after 2 s, which a slow run can exceed
            assert f"Logo colors: {brand.preset.name}" in [n.message for n in app._notifications]
            wordmark = app.query_one("#brand-wordmark").render()
            assert set(_span_colors(wordmark)) == {brand.preset.first, brand.preset.rest}
        assert seen == [*LOGO_PRESETS[1:], LOGO_PRESETS[0]]           # back to the default
        commands = [c for c in app.get_system_commands(app.screen) if isinstance(c, SystemCommand)]
        (cycle,) = [c for c in commands if c.title == "Cycle logo colors"]
        # A click in the Dashboard moves the keyboard focus into it (Textual focuses on mouse-down), so the
        # footer shows "esc Menu"; Esc returns to the menu, whose footer must be exactly as before.
        await pilot.press("escape")
        focused = app.focused
        cycle.callback()                                            # the command palette entry
        assert brand.preset is LOGO_PRESETS[1] and app.focused is focused
        await pilot.pause()
        assert await footer_line(pilot, app) == footer and shown_keys(app) == keys
        assert dict(app._bindings.key_to_bindings) == bindings and app.current_module == "dashboard"
        assert "cycle_logo_colors" not in {b.action for bs in bindings.values() for b in bs}


async def test_logo_colors_in_the_short_title_line(app_context):
    from pyoctopus.ui.widgets.brand import LOGO_PRESETS
    app = PyOctopusApp(app_context)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.click("#brand-line")                            # the one-line title on 80x24
        line = app.query_one("#brand-line").render()
        assert _span_colors(line)[:2] == [LOGO_PRESETS[1].first, LOGO_PRESETS[1].rest]
