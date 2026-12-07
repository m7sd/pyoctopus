"""Audit & Reporting (module 7), Stage 8.1: the searchable audit trail and report export.

The view reads SQLite only (services/reporting.py): when shown, every few seconds while visible, on 'r'
and as the filter changes. Keys: '/' filter (words, plus module:, outcome:, since:, until: tokens),
Enter the full record with its linked firewall / user / report rows, 'e' export a JSON, CSV or
Markdown report of the entries matching the filter, 'r' refresh.
"""

from __future__ import annotations

import json
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, Select, Static
from textual.widgets.data_table import CellDoesNotExist
from textual.worker import Worker, WorkerState

from pyoctopus.context import AppContext
from pyoctopus.core.errors import DatabaseError, ValidationError
from pyoctopus.services.reporting import (
    FORMAT_NAMES,
    FORMATS,
    AuditPage,
    AuditRecord,
    ExportError,
    ExportResult,
    command_text,
    firewall_text,
    user_text,
)
from pyoctopus.ui import format as fmt
from pyoctopus.ui.screens.live import LiveRefresh
from pyoctopus.ui.screens.monitoring import LiveTable

COLUMNS = ("Time", "Module", "Action", "Target", "Outcome")
HINT = "/ filter  ⏎ details  e export  r refresh"
FILTER_HELP = "/ Filter: words · module:users outcome:denied since:24h until:2026-11-18"
EXPORT_GROUP = "audit-export"
SUMMARY_OUTCOMES = (("success", "success"), ("denied", "denied"), ("failure", "failed"), ("cancelled", "cancelled"),
                    ("error", "error"), ("timeout", "timeout"), ("pending", "pending"))


class AuditTable(LiveTable):
    BINDINGS = [Binding("enter", "select_cursor", "Details", key_display="⏎")]


class AuditView(LiveRefresh, Vertical):
    BINDINGS = [
        Binding("slash", "filter", "Filter", key_display="/"),
        Binding("escape", "leave_filter", "List"),
        Binding("e", "export", "Export", show=False),         # in the hint line (80 columns)
        Binding("r", "reload", "Refresh", show=False),
    ]
    initial_focus = "#audit-table"             # not the filter: it would take number keys as text

    def __init__(self, ctx: AppContext) -> None:
        super().__init__(id="audit", classes="live-view")
        self.ctx = ctx
        self.refresh_interval = 5.0             # SQLite only; other modules add entries while it is open
        self.page: AuditPage | None = None
        self._query = ""                         # the filter text the running/next collection uses
        self._exporting = False
        self._records: dict[str, AuditRecord] = {}

    def compose(self) -> ComposeResult:
        yield Static("Audit & Reporting", classes="module-title")
        yield Static(Text("Loading…", style="dim"), id="audit-summary")
        yield Static(HINT, id="audit-actions", markup=False)
        yield Input(placeholder=FILTER_HELP, id="audit-filter", compact=True)
        yield AuditTable(id="audit-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        self.query_one("#audit-table", DataTable).add_columns(*COLUMNS)

    # ---- refresh (worker thread reads SQLite; the filter text is captured on the UI thread)

    def refresh_now(self) -> None:
        if self.is_mounted:
            self._query = self.query_one("#audit-filter", Input).value
        super().refresh_now()

    def collect(self) -> tuple[str, AuditPage | ValidationError]:
        query = self._query
        reporter = self.ctx.reporting
        try:
            flt = reporter.parse(query)
        except ValidationError as exc:
            return query, exc
        return query, reporter.page(flt)

    def apply(self, data: tuple[str, AuditPage | ValidationError]) -> None:
        query, page = data
        if isinstance(page, ValidationError):
            self.query_one("#audit-summary", Static).update(fmt.plain(f"Filter: {page}", "yellow"))
        else:
            self.page = page
            self._records = {str(r.id): r for r in page.records}
            self.query_one("#audit-summary", Static).update(self._summary_text(page))
            self._render_rows(page)
        if self.query_one("#audit-filter", Input).value != query:
            self.refresh_now()                  # typed while reading: read again for the latest text

    def apply_error(self, error: BaseException) -> None:
        self.query_one("#audit-summary", Static).update(
            fmt.unavailable(f"audit log unavailable ({type(error).__name__}: {error}); see the diagnostic log."))

    def _summary_text(self, page: AuditPage) -> Text:
        text = Text()
        text.append(f"{page.matching} entr{'y' if page.matching == 1 else 'ies'}", "bold")
        if page.filter.active:
            text.append(f" of {page.total}", "dim")
        for outcome, label in SUMMARY_OUTCOMES:
            if outcome in page.counts:
                count = page.counts[outcome]
                text.append(" · ", "dim").append(f"{count} {label}",
                                                 fmt.OUTCOME_STYLES[outcome] if count else "dim")
        text.append("\n")
        if page.filter.active:
            text.append("Filter: ", "bold").append_text(fmt.plain(page.filter.describe(), "cyan"))
        else:
            text.append("No filter", "dim")
        if page.truncated:
            text.append(f" · showing the newest {len(page.records)} (exports include all)", "dim")
        return text

    def _render_rows(self, page: AuditPage) -> None:
        table = self.query_one("#audit-table", DataTable)
        selected = _selected_key(table)
        table.clear()
        for record in page.records:
            e = record.entry
            table.add_row(fmt.plain(fmt.local_time(e["started_at"])), fmt.plain(e["module"]),
                          fmt.clip(e["action"], 26), fmt.clip(e["target"] or "", 30),
                          fmt.plain(e["outcome"], fmt.OUTCOME_STYLES.get(e["outcome"], "")), key=str(record.id))
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), scroll=False)

    # ---- filter, navigation, details

    def on_input_changed(self, event: Input.Changed) -> None:
        self.refresh_now()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.query_one("#audit-table", DataTable).focus()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "leave_filter":
            return self.app.focused is self.query_one("#audit-filter", Input)
        return True

    def action_filter(self) -> None:
        self.query_one("#audit-filter", Input).focus()

    def action_leave_filter(self) -> None:
        self.query_one("#audit-table", DataTable).focus()

    def action_reload(self) -> None:
        self.refresh_now()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        self.app.push_screen(AuditDetailsScreen(self._records[str(event.row_key.value)]))

    # ---- export: dialog (validates the path) → worker (build, write, audit) → notify

    def action_export(self) -> None:
        if self._exporting:
            self.app.notify("An export is already running.", severity="warning")
            return
        if self.page is None:
            self.app.notify("The audit log has not been read yet.", severity="warning")
            return
        self.app.push_screen(ExportDialog(self.ctx.reporting, self.page), self._export_chosen)

    def _export_chosen(self, choice: tuple[str, str] | None) -> None:
        if choice is None:
            return                               # closed: nothing written, nothing to audit
        fmt_name, path = choice
        reporter, flt = self.ctx.reporting, self.page.filter
        self._exporting = True
        self.run_worker(lambda: reporter.export(flt, fmt_name, path), name=EXPORT_GROUP, group=EXPORT_GROUP,
                        thread=True, exit_on_error=False)

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        # Refresh workers: Textual itself also calls LiveRefresh.on_worker_state_changed (it runs
        # the handler of every class in the MRO), so calling it here applied each refresh twice.
        if event.worker.group != EXPORT_GROUP:
            return
        if event.state is WorkerState.SUCCESS:
            self._exporting = False
            result: ExportResult = event.worker.result
            self.app.notify(f"{FORMAT_NAMES[result.format]} report saved to {result.path} ({result.rows} "
                            f"entr{'y' if result.rows == 1 else 'ies'}, SHA-256 {result.sha256[:12]}…).",
                            title="Report exported", markup=False, timeout=10)
            self.refresh_now()                   # the export's own audit entry
        elif event.state in (WorkerState.ERROR, WorkerState.CANCELLED):
            self._exporting = False
            error = event.worker.error
            known = isinstance(error, (ValidationError, ExportError, DatabaseError))
            self.app.notify(str(error) if known else f"The export stopped unexpectedly: {error}",
                            title="Export failed", severity="error", markup=False)
            self.refresh_now()


class AuditDetailsScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close"), Binding("q", "close", "Close", show=False)]

    def __init__(self, record: AuditRecord) -> None:
        super().__init__()
        self.record = record

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog help-dialog"):
            yield Label(fmt.sanitize(f"Audit entry #{self.record.id}: {self.record.entry['action']}"),
                        classes="dialog-title", markup=False)
            with VerticalScroll(id="audit-details-body"):
                yield Static(details_text(self.record), id="audit-details-text")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Close", id="close", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#close", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


def details_text(record: AuditRecord) -> Text:
    e = record.entry
    text = Text()

    def field(label: str, value: Any, style: str = "") -> None:
        text.append(f"{label}: ", "bold").append_text(fmt.plain("-" if value in (None, "") else value, style))
        text.append("\n")
    field("Started", f"{fmt.local_time(e['started_at'])} ({e['started_at']} UTC)")
    field("Finished", f"{fmt.local_time(e['finished_at'])} ({e['finished_at']} UTC)" if e["finished_at"] else None)
    field("Actor", e["actor"])
    field("Privilege", "root via sudo" if e["is_privileged"] else "unprivileged")
    field("Module", e["module"])
    field("Action", e["action"])
    field("Target", e["target"])
    field("Outcome", e["outcome"], fmt.OUTCOME_STYLES.get(e["outcome"], ""))
    field("Return code", e["return_code"])
    field("Message", e["message"])
    field("Command", command_text(record.command), "yellow")
    details = record.details
    text.append("\nDetails\n", "bold")
    if details is None:
        text.append("-\n", "dim")
    else:
        shown = json.dumps(details, indent=2, sort_keys=True, ensure_ascii=False) if not isinstance(details, str) \
            else details
        text.append(fmt.sanitize(shown, keep_newlines=True) + "\n")
    for title, rows, describe in (("Firewall actions", record.firewall, _firewall_row),
                                  ("User activity", record.users, _user_row),
                                  ("Reports", record.reports, _report_row)):
        if rows:
            text.append(f"\n{title}\n", "bold")
            for row in rows:
                text.append("  • ").append_text(fmt.plain(describe(row))).append("\n")
    return text


def _firewall_row(row: dict[str, Any]) -> str:
    parts = [firewall_text(row), f"operation {row['operation']}"]
    for key in ("direction", "port", "protocol", "source"):
        if row.get(key) is not None:
            parts.append(f"{key} {row[key]}")
    return f"{row['backend']}: " + ", ".join(parts)


def _user_row(row: dict[str, Any]) -> str:
    return user_text(row)


def _report_row(row: dict[str, Any]) -> str:
    return f"{row['report_type']} ({row['format']}) {row['file_path']} sha256 {row['sha256']}"


class ExportDialog(ModalScreen[tuple[str, str] | None]):
    """Format and destination; the path is validated here before the dialog closes."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, reporter, page: AuditPage) -> None:
        super().__init__()
        self.reporter = reporter
        self.page = page

    def compose(self) -> ComposeResult:
        page = self.page
        scope = f"{page.matching} entr{'y' if page.matching == 1 else 'ies'}"
        scope += f" matching '{page.filter.describe()}'" if page.filter.active else " (no filter)"
        with Vertical(classes="dialog"):
            yield Label("Export a report", classes="dialog-title", markup=False)
            yield Static(fmt.plain(f"Audit trail: {scope}, plus the security posture, security events and "
                                   "system alerts of the same period."), id="export-scope")
            yield Label("Format:", markup=False)
            yield Select([(FORMAT_NAMES[key], key) for key in FORMATS], value="json", allow_blank=False,
                         id="export-format", compact=True)
            yield Label("Save to (a file name for the reports directory, or a path under ~ or /tmp):", markup=False)
            yield Input(self.reporter.default_path("json"), id="export-path", compact=True)
            yield Static("", id="export-error", classes="dialog-error", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Export", id="export", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#export-path", Input).focus()

    def on_select_changed(self, event: Select.Changed) -> None:
        path_input = self.query_one("#export-path", Input)
        path = path_input.value
        for suffix in FORMATS.values():
            if path.lower().endswith(suffix):
                path_input.value = path[: -len(suffix)] + FORMATS[str(event.value)]
                break

    def _submit(self) -> None:
        fmt_name = str(self.query_one("#export-format", Select).value)
        path = self.query_one("#export-path", Input).value
        try:
            self.reporter.resolve(path, fmt_name)
        except ValidationError as exc:
            self.query_one("#export-error", Static).update(str(exc))
            return
        self.dismiss((fmt_name, path))

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "export":
            self._submit()
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


def _selected_key(table: DataTable) -> str | None:
    if table.row_count == 0:
        return None
    try:
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
    except CellDoesNotExist:
        return None
