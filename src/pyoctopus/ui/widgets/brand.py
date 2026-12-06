"""PyOctopus branding: the block-letter wordmark and the product tagline.

The wordmark uses only full and half block characters (█ ▀ ▄), which the
Linux console fonts and every common SSH terminal can display. It is at
most 44 columns wide, so it fits the content area of an 80-column terminal.
On short terminals (fewer than 30 rows) a single-line title replaces it,
so the dashboard data stays visible without scrolling.

The two colours ("Py" | "Octopus") come from a small set of presets. Clicking
the logo, or "Cycle logo colors" in the command palette (Ctrl+P), switches to
the next one for this session; nothing is saved.
"""

from __future__ import annotations

from dataclasses import dataclass

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Static

NAME = "PyOctopus"
TAGLINE = "Linux Administration & Security Console"

# Three rows per letter; lowercase letters sit on the lower two rows.
_GLYPHS = {
    "P": ("█▀▀█", "█▄▄█", "█   "),
    "y": ("    ", "█  █", "▀▀▀█"),
    "O": ("█▀▀█", "█  █", "█▄▄█"),
    "c": ("    ", "█▀▀▀", "█▄▄▄"),
    "t": ("▄█▄ ", " █  ", " █▄▄"),
    "o": ("    ", "█▀▀█", "█▄▄█"),
    "p": ("    ", "█▀▀█", "█▀▀▀"),
    "u": ("    ", "█  █", "█▄▄█"),
    "s": ("    ", "█▀▀▀", "▄▄▄█"),
}
WORDMARK_ROWS = 3
_SPLIT = 2  # "Py" | "Octopus" are drawn in two colours


@dataclass(frozen=True)
class LogoPreset:
    name: str
    first: str      # "Py"
    rest: str       # "Octopus"

    @property
    def first_style(self) -> str:
        return f"bold {self.first}"

    @property
    def rest_style(self) -> str:
        return f"bold {self.rest}"


# Bright, saturated pairs that stay readable on the dark theme, with the two halves clearly apart.
LOGO_PRESETS: tuple[LogoPreset, ...] = (
    LogoPreset("Gold & Cyan", "#f2c14e", "#4ea8de"),          # the default
    LogoPreset("Amber & Gold", "#ff8c1a", "#ffe066"),
    LogoPreset("Emerald & Teal", "#3ddc84", "#20b2aa"),
    LogoPreset("Coral & Sand", "#ff6f61", "#e9c46a"),
    LogoPreset("Violet & Sky", "#b388ff", "#6ec6ff"),
)
DEFAULT_PRESET = LOGO_PRESETS[0]


def wordmark_lines() -> list[str]:
    return [" ".join(_GLYPHS[ch][row] for ch in NAME).rstrip() for row in range(WORDMARK_ROWS)]


def wordmark_text(preset: LogoPreset = DEFAULT_PRESET) -> Text:
    text = Text(no_wrap=True, overflow="crop")
    for row in range(WORDMARK_ROWS):
        if row:
            text.append("\n")
        text.append(" ".join(_GLYPHS[ch][row] for ch in NAME[:_SPLIT]) + " ", preset.first_style)
        text.append(" ".join(_GLYPHS[ch][row] for ch in NAME[_SPLIT:]).rstrip(), preset.rest_style)
    return text


def title_line(preset: LogoPreset = DEFAULT_PRESET) -> Text:
    return Text.assemble((NAME[:_SPLIT], preset.first_style), (NAME[_SPLIT:], preset.rest_style), "  ",
                         (TAGLINE, "italic"))


class BrandHeader(Vertical):
    """Full wordmark on tall terminals; one-line title on short ones (see styles.tcss). A click on it
    runs the app's cycle_logo_colors action (the same as "Cycle logo colors" in Ctrl+P)."""

    def __init__(self) -> None:
        super().__init__(id="brand")
        self.preset = DEFAULT_PRESET
        self.tooltip = "Click to change the logo colors"

    def compose(self) -> ComposeResult:
        yield Static(wordmark_text(self.preset), id="brand-wordmark")
        yield Static(Text(TAGLINE, "italic"), id="brand-tagline")
        yield Static(title_line(self.preset), id="brand-line")

    def show_preset(self, preset: LogoPreset) -> None:
        self.preset = preset
        self.query_one("#brand-wordmark", Static).update(wordmark_text(preset))
        self.query_one("#brand-line", Static).update(title_line(preset))

    async def on_click(self, event: events.Click) -> None:
        event.stop()
        await self.app.run_action("cycle_logo_colors")
