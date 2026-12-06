"""Keyboard help: every shortcut, grouped by where it applies.

tests/ui/test_keyboard.py checks that each binding shown in the footer is
listed here, so this table cannot silently fall out of date.
"""

from __future__ import annotations

from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Static

from pyoctopus.ui.widgets.brand import NAME

SHORTCUTS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("Anywhere", (
        ("1 – 7", "Open a module"),
        ("Tab / Shift+Tab", "Move focus to the next / previous area"),
        ("Esc", "Leave a field, or return to the module menu"),
        ("?", "Show this help"),
        ("a", "Authenticate sudo (the password is typed into sudo, not PyOctopus)"),
        ("Ctrl+P", "Command palette (also: \"Cycle logo colors\"; clicking the Dashboard logo does the same)"),
        ("q", "Quit"),
    )),
    ("Module menu", (
        ("↑ ↓", "Move between modules"),
        ("Enter", "Open the highlighted module"),
    )),
    ("Tables and lists", (
        ("↑ ↓  PgUp PgDn", "Move the selection / scroll"),
        ("Home End", "First / last row"),
    )),
    ("System Monitoring", (
        ("[ ]", "Previous / next section (CPU, Memory, … Sessions)"),
        ("← →", "Change section while the section tabs are focused"),
        ("/", "Filter processes (opens the Processes section)"),
        ("Enter / Esc", "In the filter: go to the process list"),
        ("s", "Processes: change the sort order"),
        ("t", "Processes: terminate the selected process (asks first)"),
    )),
    ("User & Access", (
        ("[ ]", "Users / Groups tab"),
        ("/", "Filter the current tab"),
        ("Enter", "Users: details of the selected account, with its effective permissions (sudo rules "
                  "verified with 'sudo -l' once sudo is authenticated)"),
        ("c", "Users: create a local user (needs sudo; shows the exact command and asks first)"),
        ("l", "Users: lock / unlock the password, or disable / enable the account"),
        ("d / Delete", "Users: delete the account (type its name; the home is kept unless you opt in)"),
        ("g", "Users: add to / remove from a supplementary group"),
        ("s", "Users: grant / revoke membership of the sudo group"),
        ("k", "Users: SSH public keys (in the list: a add, d remove the highlighted key)"),
        ("p", "Users: set a password (sudo asks for YOUR password first; then passwd asks for the new one)"),
        ("c / d", "Groups: create a group / delete the selected group (type its name; system groups protected)"),
        ("r", "Refresh, including password and expiry state (when sudo is authenticated)"),
    )),
    ("Service Management", (
        ("/", "Filter: words match any column; active:failed sub:running load:loaded boot:enabled match "
              "that column exactly (combine them, e.g. boot:enabled active:inactive)"),
        ("Enter", "Details of the selected service (systemctl show and status)"),
        ("s", "Start / stop / restart (needs sudo; refused actions are shown with the reason)"),
        ("e", "Enable / disable at boot (needs sudo; asks first)"),
        ("r", "Refresh the service list"),
    )),
    ("Firewall", (
        ("/", "Filter rules by port, action or source"),
        ("a", "Add a rule (once sudo is authenticated; before that, 'a' authenticates sudo)"),
        ("d", "Delete the selected rule (the last rule allowing SSH is protected)"),
        ("t", "Turn the firewall on or off (warns when enabling would block SSH)"),
        ("r", "Refresh the rules"),
    )),
    ("Security", (
        ("/", "Filter findings by severity, category, check or value"),
        ("Enter", "Details: why it matters, current vs recommended value, remediation"),
        ("b", "Block an IP address (the selected finding's offender; needs sudo; shows the ufw command, asks first). "
              "Not for Local findings (su, sudo, console): they have no address; lock the account with 'l' in "
              "User & Access"),
        ("r", "Re-scan (read-only; after 'a', SSH and firewall checks use the live values)"),
    )),
    ("Audit & Reporting", (
        ("/", "Filter: words (all must match), module:users outcome:denied since:24h|7d|2026-11-01 until:DATE"),
        ("Enter", "Full record: actor, privilege, exact command, details, linked firewall / user / report rows"),
        ("e", "Export a JSON, CSV or Markdown report of the filtered entries (asks where; audited)"),
        ("r", "Refresh now (it also refreshes every 5 seconds while open)"),
    )),
    ("Dialogs", (
        ("← → / Tab", "Move between buttons (Cancel is selected first)"),
        ("Enter", "Press the selected button"),
        ("y / n", "Confirm / cancel"),
        ("Esc", "Cancel"),
    )),
)

MOUSE_NOTE = ("The mouse is optional: clicking a module, a section tab or a button, and scrolling tables, "
              "do the same as the keys above. Every action needs the same confirmation either way.")


def shortcut_table() -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold", no_wrap=True)
    table.add_column()
    for index, (section, rows) in enumerate(SHORTCUTS):
        if index:
            table.add_row("", "")
        table.add_row(Text(section, "bold underline"), "")
        for keys, description in rows:
            table.add_row(keys, description)
    return table


class HelpScreen(ModalScreen[None]):
    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("question_mark", "close", "Close", key_display="?", show=False),
        Binding("q", "close", "Close", show=False),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog help-dialog"):
            yield Label(f"{NAME} keyboard shortcuts", classes="dialog-title", markup=False)
            with VerticalScroll(id="help-body"):
                yield Static(shortcut_table(), id="help-table")
                yield Static(MOUSE_NOTE, id="help-mouse", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Close", id="close", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#close", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
