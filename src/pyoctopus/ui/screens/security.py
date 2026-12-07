"""Security (module 6): security posture scan and SSH login monitoring (Stage 7.1), and blocking an
offending address through the firewall (Stage 7.2).

The scan is read-only (see services/security_audit.py). It runs when the view is first shown, on 'r'
and after sudo authentication, never on a timer: each scan is audited, and with sudo it runs
'sshd -T', 'ufw status' and possibly 'journalctl', each of which sudo logs.

Keys: '/' filter, Enter details of the selected finding (risk, current vs recommended value,
remediation), 'b' block an IP address, 'r' re-scan.

Blocking uses the Firewall module's pipeline (FirewallAdmin.plan_block_ip → ConfirmDialog with the exact
``sudo -n -- ufw prepend deny from ADDRESS`` → execute → verify, audited as firewall.block_ip). With
one offending address on the selected row it is planned directly; otherwise a prompt asks for the
address, pre-filled with the first offending one. Findings about local logins (su, sudo, console) have
no address: 'b' explains that and points to User & Access instead of prompting.
"""

from __future__ import annotations

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, Static
from textual.widgets.data_table import CellDoesNotExist
from textual.worker import Worker, WorkerState

from pyoctopus.context import AppContext
from pyoctopus.core.errors import DatabaseError
from pyoctopus.core.results import ActionResult
from pyoctopus.core.validators import validate_block_address
from pyoctopus.services.firewall_admin import FirewallPlan, FirewallPlanOutcome
from pyoctopus.services.security_audit import Finding, ScanResult, matches
from pyoctopus.ui import format as fmt
from pyoctopus.ui.errors import notify_result
from pyoctopus.ui.screens.live import LiveRefresh
from pyoctopus.ui.screens.monitoring import LiveTable
from pyoctopus.ui.widgets.dialogs import ConfirmDialog, InputDialog

COLUMNS = ("Severity", "Category", "Check", "Status / value")
HINT = "/ filter  ⏎ details  b block IP  r re-scan"
BLOCK_GROUP = "security-block"
BLOCK_SUDO = "Blocking an address needs sudo authentication: press 'a', then 'b' again."
NOT_BLOCKABLE = ("Local logins (su, sudo, console, login screen) have no IP address to block. To stop an account, "
                 "lock or disable it in User & Access (3): select the user and press 'l'.")
SEVERITY_STYLE = {"FAIL": "bold red", "WARN": "yellow", "INFO": "cyan", "PASS": "green"}


class SecurityTable(LiveTable):
    BINDINGS = [Binding("enter", "select_cursor", "Details", key_display="⏎")]


class SecurityView(LiveRefresh, Vertical):
    BINDINGS = [
        Binding("slash", "filter", "Filter", key_display="/"),
        Binding("escape", "leave_filter", "List"),
        Binding("r", "rescan", "Re-scan", show=False),       # in the hint line (80 columns)
        Binding("b", "block_ip", "Block IP", show=False),
    ]
    initial_focus = "#security-table"          # not the filter: it would take number keys as text

    def __init__(self, ctx: AppContext) -> None:
        super().__init__(id="security", classes="live-view")
        self.ctx = ctx
        self.result: ScanResult | None = None
        self._stale = False                     # set after sudo authentication: re-scan when next shown
        self._busy = False                      # a block is being planned, confirmed or executed
        self._continuations: dict[Worker, object] = {}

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

    # ---- blocking an address (Stage 7.2): plan in a thread → confirm → execute in a thread → re-scan

    def action_block_ip(self) -> None:
        if self._busy:
            self.app.notify("A block is already in progress.", severity="warning")
            return
        key = _selected_key(self.query_one("#security-table", DataTable))
        finding = self.finding(key) if key is not None else None
        if finding is not None and not finding.blockable:
            self.app.notify(NOT_BLOCKABLE, title="No address to block", severity="warning", markup=False)
            return
        if not self.ctx.sudo_available:
            # 'b' has no other meaning, so it explains instead of doing nothing (cf. 'a' in the Firewall view).
            self.app.notify(BLOCK_SUDO, title="sudo needed", severity="warning")
            return
        ips = finding.source_ips if finding is not None else ()
        if len(ips) == 1:
            self._plan(ips[0])
            return
        if ips:
            listed = ", ".join(ips[:6]) + (f" (+{len(ips) - 6} more)" if len(ips) > 6 else "")
            prompt = f"Offending addresses in this finding: {listed}.\nBlock which one?"
        else:
            prompt = "Address to block (one IPv4 or IPv6 host):"
        prompt += "\nEvery incoming connection from it is denied, ahead of all other rules."
        dialog = InputDialog("Block an IP address", prompt, placeholder="e.g. 203.0.113.9",
                             validator=validate_block_address, value=ips[0] if ips else "")
        self.app.push_screen(dialog, self._address_entered)

    def _address_entered(self, address: str | None) -> None:
        if address:                              # None: closed, nothing planned and nothing to audit
            self._plan(address)

    def _plan(self, address: str) -> None:
        admin = self.ctx.firewall_admin
        self._in_worker(lambda: admin.plan_block_ip(address), self._plan_ready)

    def _in_worker(self, work, then) -> None:
        self._busy = True
        worker = self.run_worker(work, name=BLOCK_GROUP, group=BLOCK_GROUP, thread=True, exit_on_error=False)
        self._continuations[worker] = then

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        # Refresh workers: Textual itself also calls LiveRefresh.on_worker_state_changed (it runs
        # the handler of every class in the MRO), so calling it here applied each refresh twice.
        if event.worker.group != BLOCK_GROUP:
            return
        if event.state is WorkerState.SUCCESS:
            self._continuations.pop(event.worker)(event.worker.result)
        elif event.state in (WorkerState.ERROR, WorkerState.CANCELLED):
            self._continuations.pop(event.worker, None)
            self._busy = False
            self.app.notify(f"Blocking stopped unexpectedly: {event.worker.error}. Check the audit log and the "
                            "Firewall module (5).", severity="error", markup=False)

    def _plan_ready(self, outcome: FirewallPlanOutcome) -> None:
        plan = outcome.plan
        if plan is None:
            self._busy = False
            self.app.notify("; ".join(outcome.decision.reasons), title="Not allowed", severity="error",
                            markup=False)
            return
        state = "active" if plan.before.active else "inactive"
        lines = [f"Block {plan.block.address}? Every incoming connection from it will be denied.",
                 f"The firewall is {state}.", "", *plan.warnings]
        command = list(plan.argv) if self.ctx.runner.is_root else ["sudo", "-n", "--", *plan.argv]
        danger = any(w.startswith("Logged in") or "private address" in w for w in plan.warnings)
        dialog = ConfirmDialog("Block IP address", "\n".join(lines), command=command, confirm_label="Block",
                               danger=danger)
        self.app.push_screen(dialog, lambda ok: self._confirmed(plan, ok))

    def _confirmed(self, plan: FirewallPlan, ok: bool | None) -> None:
        admin = self.ctx.firewall_admin
        if not ok:
            self._busy = False
            try:
                admin.record_cancelled(plan)
                self.app.notify(f"Blocking {plan.block.address} cancelled; nothing was run.")
            except DatabaseError as exc:
                self.app.notify(f"Cancelled; nothing was run. The cancellation could not be audited: {exc}",
                                severity="error", markup=False)
            return
        self._in_worker(lambda: admin.execute(plan), self._blocked)

    def _blocked(self, result: ActionResult) -> None:
        self._busy = False
        if result.ok and "verification found" in result.message:
            self.app.notify(result.message, title="Done, with warnings", severity="warning", markup=False)
        else:
            notify_result(self.app, result)
        if result.ok:
            self.refresh_now()                   # re-scan: the firewall findings reflect the new rule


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
        if f.source_ips:
            listed = ", ".join(f.source_ips[:10]) + (f" (+{len(f.source_ips) - 10} more)" if len(f.source_ips) > 10
                                                    else "")
            text.append("\n\nSource addresses: ", "bold").append_text(fmt.plain(listed))
            text.append("\nClose this, then press 'b' to block one (needs sudo; asks first).", "dim")
        text.append("\n\nPyOctopus does not apply the remediation: review it, then run it yourself.", "dim")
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
