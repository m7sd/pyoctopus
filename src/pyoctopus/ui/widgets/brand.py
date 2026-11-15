"""PyOctopus branding: the block-letter wordmark and the product tagline.

The wordmark uses only full and half block characters (█ ▀ ▄), which the
Linux console fonts and every common SSH terminal can display. It is at
most 44 columns wide, so it fits the content area of an 80-column terminal.
On short terminals (fewer than 30 rows) a single-line title replaces it,
so the dashboard data stays visible without scrolling.
"""

from __future__ import annotations

from rich.text import Text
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


def wordmark_lines() -> list[str]:
    return [" ".join(_GLYPHS[ch][row] for ch in NAME).rstrip() for row in range(WORDMARK_ROWS)]


def wordmark_text(first_style: str = "bold #f2c14e", rest_style: str = "bold #4ea8de") -> Text:
    text = Text(no_wrap=True, overflow="crop")
    for row in range(WORDMARK_ROWS):
        if row:
            text.append("\n")
        text.append(" ".join(_GLYPHS[ch][row] for ch in NAME[:_SPLIT]) + " ", first_style)
        text.append(" ".join(_GLYPHS[ch][row] for ch in NAME[_SPLIT:]).rstrip(), rest_style)
    return text


def title_line() -> Text:
    return Text.assemble((NAME[:_SPLIT], "bold #f2c14e"), (NAME[_SPLIT:], "bold #4ea8de"), "  ", (TAGLINE, "italic"))


class BrandHeader(Vertical):
    """Full wordmark on tall terminals; one-line title on short ones (see styles.tcss)."""

    def __init__(self) -> None:
        super().__init__(id="brand")

    def compose(self) -> ComposeResult:
        yield Static(wordmark_text(), id="brand-wordmark")
        yield Static(Text(TAGLINE, "italic"), id="brand-tagline")
        yield Static(title_line(), id="brand-line")
