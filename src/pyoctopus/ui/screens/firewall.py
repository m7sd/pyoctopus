"""Firewall Management (module 5), Stage 6.1: UFW status and rules.

The rules need root ('ufw status numbered'), so they are read only when sudo is already authenticated:
when the view is shown, on 'r', after sudo authentication and after a change (never polled, since each
sudo call is logged). Without sudo the view shows the default policies (world-readable) and says so.

Keys: '/' filter, 'a' add a rule, 'd' delete the selected rule, 't' turn the firewall on/off, 'r'
refresh. While sudo is not authenticated, 'a' keeps its app-wide meaning (authenticate sudo).
Every change shows the exact ``sudo -n -- ufw …`` command and the anti-lockout warnings first.
"""

from __future__ import annotations

from dataclasses import dataclass

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, Select, Static
from textual.widgets.data_table import CellDoesNotExist
from textual.worker import Worker, WorkerState

from pyoctopus.context import AppContext
from pyoctopus.core.errors import DatabaseError, ValidationError
from pyoctopus.core.results import ActionResult
from pyoctopus.services.firewall_admin import (
    SUDO_NEEDED,
    FirewallPlan,
    FirewallPlanOutcome,
    FirewallSnapshot,
    parse_rule_spec,
)
from pyoctopus.ui import format as fmt
from pyoctopus.ui.errors import notify_result
from pyoctopus.ui.screens.live import LiveRefresh
from pyoctopus.ui.screens.monitoring import LiveTable
from pyoctopus.ui.widgets.dialogs import ConfirmDialog

COLUMNS = ("#", "To", "Action", "From", "Notes")
HINT = "/ filter  a add  d delete  t on/off  r refresh"
CHANGE_GROUP = "firewall-change"
ACTION_STYLE = {"ALLOW": "green", "LIMIT": "yellow", "DENY": "red", "REJECT": "red"}


@dataclass(frozen=True)
class RuleRequest:
    action: str
    port: str
    proto: str
    source: str = ""


class FirewallTable(LiveTable):
    pass


class FirewallView(LiveRefresh, Vertical):
    BINDINGS = [
        Binding("slash", "filter", "Filter", key_display="/"),
        Binding("escape", "leave_filter", "List"),
        # In the hint line, not the footer (80 columns). 'a' adds only once sudo is authenticated;
        # until then it stays the app's "authenticate sudo" key (see check_action).
        Binding("a", "add_rule", "Add rule", show=False),
        Binding("d", "delete_rule", "Delete rule", show=False),
        Binding("t", "toggle", "On/off", show=False),
        Binding("r", "reload", "Refresh", show=False),
    ]
    initial_focus = "#firewall-table"          # not the filter: it would take number keys as text

    def __init__(self, ctx: AppContext) -> None:
        super().__init__(id="firewall", classes="live-view")
        self.ctx = ctx
        self.refresh_interval = 300.0           # privileged reads: mostly on demand, see the module docstring
        self.snapshot: FirewallSnapshot | None = None
        self._busy = False
        self._continuations: dict[Worker, object] = {}

    def compose(self) -> ComposeResult:
        yield Static("Firewall", classes="module-title")
        yield Static("", id="fw-status")
        yield Static(HINT, id="fw-actions", markup=False)
        yield Input(placeholder="/ Filter by port, action or source", id="fw-filter", compact=True)
        yield FirewallTable(id="firewall-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        self.query_one("#firewall-table", DataTable).add_columns(*COLUMNS)

    # ---- refresh

    def collect(self) -> FirewallSnapshot:
        return self.ctx.firewall_admin.snapshot()

    def apply(self, snapshot: FirewallSnapshot) -> None:
        self.snapshot = snapshot
        self._render_rules()

    def apply_error(self, error: BaseException) -> None:
        self.query_one("#fw-status", Static).update(
            fmt.unavailable(f"firewall refresh failed ({type(error).__name__}: {error}); see the diagnostic log."))

    def _render_rules(self) -> None:
        snap = self.snapshot
        status = Text()
        defaults = snap.defaults
        policy = (f"incoming {defaults.get('incoming', '?')}, outgoing {defaults.get('outgoing', '?')}"
                  if defaults else "unknown")
        if snap.error:
            status.append("UFW: ", "bold").append("unknown", "yellow")
            status.append(f" · defaults: {policy}\n", "dim").append_text(fmt.plain(snap.error, "yellow"))
        else:
            status.append("UFW: ", "bold").append("active" if snap.active else "inactive",
                                                  "green" if snap.active else "red")
            ports = ", ".join(map(str, snap.effective_ssh_ports)) or "none (sshd not installed)"
            status.append(f" · defaults: {policy} · SSH port {ports} · {len(snap.rules)} rule(s)", "dim")
            if not snap.active and snap.rules:
                status.append("\nInactive: these saved rules apply once the firewall is enabled.", "dim")
        for note in snap.notes:
            status.append("\n").append_text(fmt.plain(note, "yellow"))
        self.query_one("#fw-status", Static).update(status)

        table = self.query_one("#firewall-table", DataTable)
        selected = _selected_key(table)
        table.clear()
        query = self.query_one("#fw-filter", Input).value.strip().lower()
        ssh_ports = snap.effective_ssh_ports
        for index, rule in enumerate(snap.rules):
            if query and query not in rule.text.lower() and query not in rule.comment.lower():
                continue
            notes = []
            if rule.allows_ssh(ssh_ports):
                notes.append("SSH")
            if rule.comment:
                notes.append(rule.comment)
            key = f"rule-{rule.number}" if rule.number is not None else f"saved-{index}"
            table.add_row(fmt.plain(rule.number if rule.number is not None else "-"), fmt.clip(rule.to, 30),
                          fmt.plain(f"{rule.action} {rule.direction}".strip(), ACTION_STYLE.get(rule.action, "")),
                          fmt.clip(rule.source, 30), fmt.clip(" · ".join(notes) or "", 30, "bold" if "SSH" in notes else ""),
                          key=key)
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), scroll=False)

    # ---- filter and navigation

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "fw-filter" and self.snapshot is not None:
            self._render_rules()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "fw-filter":
            self.query_one("#firewall-table", DataTable).focus()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "leave_filter":
            return self.app.focused is self.query_one("#fw-filter", Input)
        if action == "add_rule":
            return self.ctx.sudo_available       # otherwise 'a' falls through to "authenticate sudo"
        return True

    def action_filter(self) -> None:
        self.query_one("#fw-filter", Input).focus()

    def action_leave_filter(self) -> None:
        self.query_one("#firewall-table", DataTable).focus()

    def action_reload(self) -> None:
        self.refresh_now()

    # ---- shared plumbing (one change at a time, work in a thread)

    def _ready(self) -> bool:
        if self._busy:
            self.app.notify("A firewall change is already in progress.", severity="warning")
            return False
        if not self.ctx.sudo_available:
            self.app.notify(SUDO_NEEDED, title="sudo needed", severity="warning")
            return False
        return True

    def _in_worker(self, work, then) -> None:
        self._busy = True
        worker = self.run_worker(work, name=CHANGE_GROUP, group=CHANGE_GROUP, thread=True, exit_on_error=False)
        self._continuations[worker] = then

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        # Refresh workers: Textual itself also calls LiveRefresh.on_worker_state_changed (it runs
        # the handler of every class in the MRO), so calling it here applied each refresh twice.
        if event.worker.group != CHANGE_GROUP:
            return
        if event.state is WorkerState.SUCCESS:
            self._continuations.pop(event.worker)(event.worker.result)
        elif event.state in (WorkerState.ERROR, WorkerState.CANCELLED):
            self._continuations.pop(event.worker, None)
            self._busy = False
            self.app.notify(f"The firewall action stopped unexpectedly: {event.worker.error}. Check the audit log "
                            "and the rule list.", severity="error", markup=False)

    def _plan_ready(self, outcome: FirewallPlanOutcome, request: RuleRequest | None = None) -> None:
        if outcome.plan is None:
            self._busy = False
            if request is not None:
                self._open_add(request, "; ".join(outcome.decision.reasons))
            else:
                self.app.notify("; ".join(outcome.decision.reasons), title="Not allowed", severity="error",
                                markup=False)
            return
        plan = outcome.plan
        state = "active" if plan.before.active else "inactive"
        question = {
            "enable": "Enable the firewall (UFW)?", "disable": "Disable the firewall (UFW)?",
            "rule_add": f"Add the rule '{plan.spec.text if plan.spec else ''}'?",
            "rule_delete": f"Delete rule {plan.number}: {plan.rule_text}?",
        }[plan.action]
        lines = [question, f"The firewall is {state}.", "", *plan.warnings]
        command = list(plan.argv) if self.ctx.runner.is_root else ["sudo", "-n", "--", *plan.argv]
        danger = plan.action in ("rule_delete", "disable") or any(w.startswith("HIGH RISK") for w in plan.warnings)
        title = {"enable": "Enable firewall", "disable": "Disable firewall", "rule_add": "Add firewall rule",
                 "rule_delete": "Delete firewall rule"}[plan.action]
        dialog = ConfirmDialog(title, "\n".join(lines), command=command, confirm_label="Confirm", danger=danger)
        self.app.push_screen(dialog, lambda ok: self._confirmed(plan, ok))

    def _confirmed(self, plan: FirewallPlan, ok: bool | None) -> None:
        admin = self.ctx.firewall_admin
        if not ok:
            self._busy = False
            try:
                admin.record_cancelled(plan)
                self.app.notify(f"{plan.audit_action} cancelled; nothing was run.")
            except DatabaseError as exc:
                self.app.notify(f"Cancelled; nothing was run. The cancellation could not be audited: {exc}",
                                severity="error", markup=False)
            return
        self._in_worker(lambda: admin.execute(plan), self._done)

    def _done(self, result: ActionResult) -> None:
        self._busy = False
        if result.ok and "verification found" in result.message:
            self.app.notify(result.message, title="Done, with warnings", severity="warning", markup=False)
        else:
            notify_result(self.app, result)
        self.refresh_now()

    # ---- actions

    def action_add_rule(self) -> None:
        if self._ready():
            self._open_add()

    def _open_add(self, request: RuleRequest | None = None, error: str = "") -> None:
        self.app.push_screen(AddRuleDialog(request, error), self._rule_entered)

    def _rule_entered(self, request: RuleRequest | None) -> None:
        if request is None:                     # form closed: nothing planned, nothing to audit
            return
        admin = self.ctx.firewall_admin
        self._in_worker(lambda: admin.plan_add(request.action, request.port, request.proto, request.source),
                        lambda outcome: self._plan_ready(outcome, request))

    def action_delete_rule(self) -> None:
        if not self._ready():
            return
        key = _selected_key(self.query_one("#firewall-table", DataTable))
        if key is None:
            self.app.notify("Select a rule in the list first.", severity="warning")
            return
        if not key.startswith("rule-"):
            self.app.notify("Rules are numbered only while the firewall is active; enable it first.",
                            severity="warning")
            return
        admin = self.ctx.firewall_admin
        number = int(key.removeprefix("rule-"))
        self._in_worker(lambda: admin.plan_delete(number), self._plan_ready)

    def action_toggle(self) -> None:
        if self._ready():
            admin = self.ctx.firewall_admin
            self._in_worker(admin.plan_toggle, self._plan_ready)


class AddRuleDialog(ModalScreen[RuleRequest | None]):
    """Action, port, protocol and an optional source. Validated here, when planned, and by the ufw rule."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, initial: RuleRequest | None = None, error: str = "") -> None:
        super().__init__()
        self._initial = initial or RuleRequest("allow", "", "tcp")
        self._error = error

    def compose(self) -> ComposeResult:
        initial = self._initial
        with Vertical(classes="dialog"):
            yield Label("Add a firewall rule (incoming)", classes="dialog-title", markup=False)
            yield Label("Action:", markup=False)
            yield Select([("allow", "allow"), ("deny", "deny"), ("limit (allow, rate-limited)", "limit")],
                         value=initial.action, allow_blank=False, id="rule-action", compact=True)
            yield Label("Port (1-65535) and protocol:", markup=False)
            with Horizontal(classes="group-row"):
                yield Input(initial.port, id="rule-port", compact=True, max_length=5, placeholder="e.g. 443")
                yield Select([("tcp", "tcp"), ("udp", "udp")], value=initial.proto, allow_blank=False,
                             id="rule-proto", compact=True)
            yield Label("Source address or network (empty = anywhere):", markup=False)
            yield Input(initial.source, id="rule-source", compact=True, max_length=64, placeholder="e.g. 10.0.0.0/8")
            yield Static(self._error, id="rule-error", classes="dialog-error", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Next", id="next", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#rule-port", Input).focus()

    def _request(self) -> RuleRequest:
        return RuleRequest(str(self.query_one("#rule-action", Select).value), self.query_one("#rule-port", Input).value,
                           str(self.query_one("#rule-proto", Select).value), self.query_one("#rule-source", Input).value)

    def _submit(self) -> None:
        request = self._request()
        try:
            parse_rule_spec(request.action, request.port, request.proto, request.source)
        except ValidationError as exc:
            self.query_one("#rule-error", Static).update(str(exc))
            return
        self.dismiss(request)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "next":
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
