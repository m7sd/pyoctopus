"""Reusable modal dialogs.

Text that may come from the system (command output, usernames, log lines)
is rendered with markup disabled so it cannot inject Rich/Textual markup.
"""

from __future__ import annotations

import shlex
from collections.abc import Callable, Sequence
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static

from pyoctopus.core.errors import ValidationError
from pyoctopus.ui.format import sanitize

# Left/Right move between a dialog's buttons; an Input that has focus keeps them for its cursor.
BUTTON_ARROWS = [
    Binding("left", "app.focus_previous", "Previous button", show=False),
    Binding("right", "app.focus_next", "Next button", show=False),
]


class ConfirmDialog(ModalScreen[bool]):
    """Ask before a change is made. Shows the exact command that will run."""

    BINDINGS = [
        Binding("y", "confirm", "Confirm"),
        Binding("n", "cancel", "Cancel"),
        Binding("escape", "cancel", "Cancel"),
        *BUTTON_ARROWS,
    ]

    def __init__(self, title: str, message: str, command: Sequence[str] | None = None,
                 confirm_label: str = "Confirm", danger: bool = False) -> None:
        super().__init__()
        self._title = sanitize(title)
        self._message = sanitize(message, keep_newlines=True)
        self._command = [sanitize(part) for part in command] if command else None
        self._confirm_label = confirm_label
        self._danger = danger

    def compose(self) -> ComposeResult:
        # The message scrolls if it is long; the command and the buttons always stay visible (80x24).
        with Vertical(classes="dialog"):
            yield Label(self._title, classes="dialog-title", markup=False)
            with VerticalScroll(classes="dialog-body"):
                yield Static(self._message, markup=False)
            if self._command:
                yield Static("Command: " + shlex.join(self._command), classes="dialog-command", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button(self._confirm_label, id="confirm", variant="error" if self._danger else "primary")
                yield Button("Cancel", id="cancel", variant="default")

    def on_mount(self) -> None:
        self.query_one("#cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm")

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


class InputDialog(ModalScreen[str | None]):
    """Ask for one value; the validator runs before the dialog closes."""

    BINDINGS = [Binding("escape", "cancel", "Cancel"), *BUTTON_ARROWS]

    def __init__(self, title: str, prompt: str, *, placeholder: str = "",
                 validator: Callable[[str], Any] | None = None, value: str = "") -> None:
        super().__init__()
        self._title = sanitize(title)
        self._prompt = sanitize(prompt, keep_newlines=True)
        self._placeholder = placeholder
        self._validator = validator
        self._value = sanitize(value)

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(self._title, classes="dialog-title", markup=False)
            yield Static(self._prompt, markup=False)
            yield Input(self._value, placeholder=self._placeholder, id="value")
            yield Static("", id="error", classes="dialog-error", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("OK", id="ok", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#value", Input).focus()

    def _submit(self) -> None:
        value = self.query_one("#value", Input).value.strip()
        if self._validator is not None:
            try:
                self._validator(value)
            except ValidationError as exc:
                self.query_one("#error", Static).update(str(exc))
                return
        self.dismiss(value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ok":
            self._submit()
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ErrorDialog(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close"), Binding("enter", "close", "Close"), *BUTTON_ARROWS]

    def __init__(self, title: str, message: str) -> None:
        super().__init__()
        self._title = sanitize(title)
        self._message = sanitize(message, keep_newlines=True)

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog dialog-danger"):
            yield Label(self._title, classes="dialog-title", markup=False)
            yield Static(self._message, markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Close", id="close", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
