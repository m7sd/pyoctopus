"""Security (module 6), Stage 7.1: security posture scan and SSH login monitoring.

The scan is read-only (see services/security_audit.py). It runs when the view is first shown, on 'r'
and after sudo authentication, never on a timer: each scan is audited, and with sudo it runs
'sshd -T', 'ufw status' and possibly 'journalctl', each of which sudo logs.

Keys: '/' filter, Enter details of the selected finding (risk, current vs recommended value,
remediation), 'r' re-scan.
"""

from __future__ import annotations

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, Static
from textual.widgets.data_table import CellDoesNotExist

from pyoctopus.context import AppContext
from pyoctopus.services.security_audit import Finding, ScanResult, matches
from pyoctopus.ui import format as fmt
from pyoctopus.ui.screens.live import LiveRefresh
from pyoctopus.ui.screens.monitoring import LiveTable

COLUMNS = ("Severity", "Category", "Check", "Status / value")
HINT = "/ filter  ⏎ details  r re-scan"
SEVERITY_STYLE = {"FAIL": "bold red", "WARN": "yellow", "INFO": "cyan", "PASS": "green"}


class SecurityTable(LiveTable):
    BINDINGS = [Binding("enter", "select_cursor", "Details", key_display="⏎")]


class SecurityView(LiveRefresh, Vertical):
    BINDINGS = [
        Binding("slash", "filter", "Filter", key_display="/"),
        Binding("escape", "leave_filter", "List"),
        Binding("r", "rescan", "Re-scan", show=False),       # in the hint line (80 columns)
    ]
    initial_focus = "#security-table"          # not the filter: it would take number keys as text

    def __init__(self, ctx: AppContext) -> None:
        super().__init__(id="security", classes="live-view")
        self.ctx = ctx
        self.result: ScanResult | None = None
        self._stale = False                     # set after sudo authentication: re-scan when next shown

    def compose(self) -> ComposeResult:
        yield Static("Security", classes="module-title")
        yield Static(Text("Scanning…", style="dim"), id="sec-summary")
        yield Static(HINT, id="sec-actions", markup=False)
        yield Input(placeholder="/ Filter by severity, category, check or value", id="sec-filter", compact=True)
        yield SecurityTable(id="security-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        self.query_one("#security-table", DataTable).add_columns(*COLUMNS)

    # ---- scanning: on demand only (see the module docstring), so no refresh timer

    def start_refresh(self) -> None:
        self._refresh_active = True
        if self.result is None or self._stale:
            self.refresh_now()

    def invalidate(self) -> None:
        """The privileges changed: re-scan now if visible, otherwise when next shown."""
        self._stale = True
        self.refresh_now()

    def refresh_now(self) -> None:
        if self._refresh_active and not self._refresh_busy:
            self.query_one("#sec-summary", Static).update(self._summary_text(scanning=True))
        super().refresh_now()

    def collect(self) -> ScanResult:
        return self.ctx.security_scanner.scan()

    def apply(self, result: ScanResult) -> None:
        self.result = result
        self._stale = False
        self.query_one("#sec-summary", Static).update(self._summary_text())
        self._render_findings()

    def apply_error(self, error: BaseException) -> None:
        self.query_one("#sec-summary", Static).update(
            fmt.unavailable(f"security scan failed ({type(error).__name__}: {error}); see the diagnostic log."))

    def _summary_text(self, scanning: bool = False) -> Text:
        result = self.result
        text = Text()
        if result is None:
            return text.append("Scanning…", "dim")
        counts = result.counts
        for label, severity in (("passed", "PASS"), ("warnings", "WARN"), ("failed", "FAIL"), ("info", "INFO")):
            if severity != "PASS":
                text.append(" · ", "dim")
            text.append(f"{counts[severity]} {label}", SEVERITY_STYLE[severity] if counts[severity] else "dim")
        stamp = result.finished.replace("T", " ")[:19]
        text.append(f" · scanned {stamp}" + (" (sudo)" if result.sudo else " (no sudo)"), "dim")
        if scanning:
            text.append(" · re-scanning…", "dim")
        for note in result.notes:
            text.append("\n").append_text(fmt.plain(note, "yellow"))
        return text

    def _render_findings(self) -> None:
        table = self.query_one("#security-table", DataTable)
        selected = _selected_key(table)
        table.clear()
        query = self.query_one("#sec-filter", Input).value
        for finding in self.result.findings:
            if not matches(finding, query):
                continue
            table.add_row(fmt.plain(finding.severity, SEVERITY_STYLE[finding.severity]), fmt.plain(finding.category),
                          fmt.clip(finding.check, 34), fmt.clip(finding.value, 48), key=finding.id)
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), scroll=False)

    def finding(self, finding_id: str) -> Finding:
        """A finding of the displayed scan (the table only ever shows rows of self.result)."""
        return next(f for f in self.result.findings if f.id == finding_id)

    # ---- filter, navigation and details (the view has one Input and one DataTable)

    def on_input_changed(self, event: Input.Changed) -> None:
        if self.result is not None:
            self._render_findings()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.query_one("#security-table", DataTable).focus()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "leave_filter":
            return self.app.focused is self.query_one("#sec-filter", Input)
        return True

    def action_filter(self) -> None:
        self.query_one("#sec-filter", Input).focus()

    def action_leave_filter(self) -> None:
        self.query_one("#security-table", DataTable).focus()

    def action_rescan(self) -> None:
        if self._refresh_busy:
            self.app.notify("A scan is already running.", severity="warning")
            return
        self.refresh_now()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        self.app.push_screen(FindingDetailsScreen(self.finding(str(event.row_key.value))))


class FindingDetailsScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close"), Binding("q", "close", "Close", show=False)]

    def __init__(self, finding: Finding) -> None:
        super().__init__()
        self.finding = finding

    def compose(self) -> ComposeResult:
        f = self.finding
        text = Text()
        text.append("Severity: ", "bold").append(f.severity, SEVERITY_STYLE[f.severity])
        text.append("   Category: ", "bold").append_text(fmt.plain(f.category)).append("\n\n")
        text.append("Current: ", "bold").append_text(fmt.plain(f.value)).append("\n")
        text.append("Recommended: ", "bold").append_text(fmt.plain(f.expected)).append("\n\n")
        text.append("Why it matters\n", "bold").append_text(fmt.plain(f.rationale or "-")).append("\n\n")
        text.append("Remediation\n", "bold")
        if f.remediation:
            text.append_text(fmt.plain(f.remediation, "yellow"))
        else:
            text.append("Nothing to do." if f.severity == "PASS" else "-", "dim")
        text.append("\n\nPyOctopus does not apply this change: review it, then run it yourself.", "dim")
        with Vertical(classes="dialog help-dialog"):
            yield Label(fmt.sanitize(f"Security check: {f.check}"), classes="dialog-title", markup=False)
            with VerticalScroll(id="sec-details-body"):
                yield Static(text, id="sec-details-text")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Close", id="close", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#close", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


def _selected_key(table: DataTable) -> str | None:
    if table.row_count == 0:
        return None
    try:
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
    except CellDoesNotExist:
        return None
