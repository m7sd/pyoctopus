"""Service Management (module 4), Stage 5.1: systemd services.

The table merges loaded units (``list-units --all``) with unit files (``list-unit-files``), so a
disabled service that is not loaded still appears. Reading needs no sudo. Keys on the table:

* '/' filter: plain words match any column (name, states, description); the tokens active:, sub:,
  load: and boot: match that column exactly (e.g. active:failed, boot:enabled active:inactive);
* Enter: details (``systemctl show`` properties and ``systemctl status``), scrollable;
* 's' start / stop / restart: a chooser that disables the actions the policy refuses, with the reason;
* 'e' enable / disable at boot (whichever applies), confirmed.

Every change shows the exact ``sudo -n -- systemctl ACTION -- UNIT.service`` command and the
policy warnings, then runs through ServiceAdmin.execute, which re-reads the state and re-checks
the policy first, and verifies the result afterwards.
"""

from __future__ import annotations

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, OptionList, Static
from textual.widgets.data_table import CellDoesNotExist
from textual.widgets.option_list import Option
from textual.worker import Worker, WorkerState

from pyoctopus.context import AppContext
from pyoctopus.core.errors import DatabaseError
from pyoctopus.core.results import ActionResult
from pyoctopus.services.account_policy import Decision
from pyoctopus.services.service_admin import SUDO_NEEDED, ServiceList, ServicePlan, ServicePlanOutcome, ServiceRow
from pyoctopus.services.service_policy import LIFECYCLE, ServiceState, is_protected
from pyoctopus.ui import format as fmt
from pyoctopus.ui.errors import notify_result
from pyoctopus.ui.screens.live import LiveRefresh
from pyoctopus.ui.screens.monitoring import LiveTable
from pyoctopus.ui.widgets.dialogs import ConfirmDialog

COLUMNS = ("Unit", "Load", "Active", "Sub", "Boot", "Description")
UNIT_WIDTH, DESCRIPTION_WIDTH = 34, 44
HINT = "/ filter  s start/stop  e boot  ⏎ details  r refresh"
CHANGE_GROUP = "service-change"
ACTIVE_STYLE = {"active": "green", "failed": "red", "activating": "yellow", "deactivating": "yellow"}
LABELS = {"start": "Start", "stop": "Stop", "restart": "Restart", "enable": "Enable at boot",
          "disable": "Disable at boot"}


FILTER_HELP = "/ Filter: words · active:failed sub:running load:loaded boot:enabled"
STATE_TOKENS = ("active", "sub", "load", "boot")          # ServiceRow fields a token can match exactly


def parse_service_query(query: str) -> tuple[dict[str, str], tuple[str, ...]]:
    """'snap active:active Boot:Enabled' -> ({"active": "active", "boot": "enabled"}, ("snap",)).

    Tokens are case-insensitive. Any other key:value (or a token with no value, e.g. 'active:') is a
    plain word, so names and descriptions containing ':' are still found. A repeated token: the last wins.
    A leading '/' is ignored: pressing '/' again inside the filter types it, and unit names never start
    with one.
    """
    tokens: dict[str, str] = {}
    words: list[str] = []
    for part in query.strip().lstrip("/").lower().split():
        key, sep, value = part.partition(":")
        if sep and key in STATE_TOKENS and value:
            tokens[key] = value
        else:
            words.append(part)
    return tokens, tuple(words)


def filter_services(services: tuple[ServiceRow, ...], query: str) -> list[ServiceRow]:
    """Every token must equal its column, and every plain word must appear in some column (AND)."""
    tokens, words = parse_service_query(query)
    if not tokens and not words:
        return list(services)
    matches = []
    for s in services:
        if any(getattr(s, key).lower() != value for key, value in tokens.items()):
            continue
        fields = [f.lower() for f in (s.unit, s.load, s.active, s.sub, s.boot, s.description)]
        if all(any(word in f for f in fields) for word in words):
            matches.append(s)
    return matches


class ServiceTable(LiveTable):
    BINDINGS = [Binding("enter", "select_cursor", "Details", key_display="⏎")]


class ServicesView(LiveRefresh, Vertical):
    BINDINGS = [
        Binding("slash", "filter", "Filter", key_display="/"),
        Binding("escape", "leave_filter", "List"),
        # Shown in the hint line, not the footer (80 columns); '?' help lists them all.
        Binding("s", "lifecycle", "Start/stop", show=False),
        Binding("e", "boot", "Enable/disable", show=False),
        Binding("r", "reload", "Refresh", show=False),
    ]

    initial_focus = "#services-table"          # not the filter: it would take number keys as text

    def __init__(self, ctx: AppContext) -> None:
        super().__init__(id="services", classes="live-view")
        self.ctx = ctx
        self.refresh_interval = 30.0
        self.listing: ServiceList | None = None
        self._busy = False
        self._continuations: dict[Worker, object] = {}

    def compose(self) -> ComposeResult:
        yield Static("Service Management", classes="module-title")
        yield Static("", id="svc-status")
        yield Static(HINT, id="svc-actions", markup=False)
        yield Input(placeholder=FILTER_HELP, id="svc-filter", compact=True)
        yield ServiceTable(id="services-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        self.query_one("#services-table", DataTable).add_columns(*COLUMNS)

    # ---- refresh

    def collect(self) -> ServiceList:
        return self.ctx.service_admin.list_services()

    def apply(self, listing: ServiceList) -> None:
        self.listing = listing
        self._render_table()

    def apply_error(self, error: BaseException) -> None:
        self.query_one("#svc-status", Static).update(
            fmt.unavailable(f"service refresh failed ({type(error).__name__}: {error}); see the diagnostic log."))

    def _render_table(self) -> None:
        listing = self.listing
        table = self.query_one("#services-table", DataTable)
        selected = _selected_key(table)
        table.clear()
        status = Text()
        if listing.error:
            status.append_text(fmt.unavailable(listing.error))
        else:
            running = sum(1 for s in listing.services if s.active == "active")
            failed = sum(1 for s in listing.services if s.active == "failed")
            status.append(f"{len(listing.services)} services · {running} active · ", "dim")
            status.append(f"{failed} failed", "red" if failed else "dim")
            status.append(f" · updated {fmt.local_time_now()}", "dim")
            if not self.ctx.sudo_available:
                status.append(" · changes need sudo (press 'a')", "dim")
        for note in listing.notes:
            status.append("\n").append_text(fmt.plain(note, "yellow"))
        self.query_one("#svc-status", Static).update(status)
        query = self.query_one("#svc-filter", Input).value
        for row in filter_services(listing.services, query):
            table.add_row(fmt.clip(row.unit, UNIT_WIDTH, "bold" if is_protected(row.unit) else ""),
                          fmt.plain(row.load, "" if row.load == "loaded" else "dim"),
                          fmt.plain(row.active, ACTIVE_STYLE.get(row.active, "dim")), fmt.plain(row.sub),
                          fmt.plain(row.boot or "-", "dim" if row.boot in ("static", "") else ""),
                          fmt.clip(row.description, DESCRIPTION_WIDTH), key=row.unit)
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), scroll=False)

    # ---- filter and navigation

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "svc-filter" and self.listing is not None:
            self._render_table()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "svc-filter":
            self.query_one("#services-table", DataTable).focus()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "leave_filter":
            return self.app.focused is self.query_one("#svc-filter", Input)
        return True

    def action_filter(self) -> None:
        self.query_one("#svc-filter", Input).focus()

    def action_leave_filter(self) -> None:
        self.query_one("#services-table", DataTable).focus()

    def action_reload(self) -> None:
        self.refresh_now()

    # ---- shared plumbing (one change at a time, work in a thread)

    def _selected(self) -> str | None:
        unit = _selected_key(self.query_one("#services-table", DataTable))
        if unit is None:
            self.app.notify("Select a service in the list first.", severity="warning")
        elif unit.endswith("@.service"):
            self.app.notify(f"{unit} is a template; select one of its instances instead.", severity="warning")
            return None
        return unit

    def _ready(self) -> bool:
        if self._busy:
            self.app.notify("A service change is already in progress.", severity="warning")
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
            self.app.notify(f"The service action stopped unexpectedly: {event.worker.error}. Check the audit log "
                            "and the service list.", severity="error", markup=False)

    def _plan_ready(self, outcome: ServicePlanOutcome) -> None:
        if outcome.plan is None:
            self._busy = False
            self.app.notify("; ".join(outcome.decision.reasons), title="Not allowed", severity="error", markup=False)
            return
        plan = outcome.plan
        before = plan.before
        lines = [f"{LABELS[plan.action]} {plan.unit}?", f"Description: {before.description or '-'}",
                 f"Now: {before.active}/{before.sub}, boot: {before.file_state or 'n/a'}", "", *plan.warnings]
        command = list(plan.argv) if self.ctx.runner.is_root else ["sudo", "-n", "--", *plan.argv]
        dialog = ConfirmDialog(LABELS[plan.action], "\n".join(lines), command=command, confirm_label="Confirm",
                               danger=plan.action in ("stop", "restart", "disable"))
        self.app.push_screen(dialog, lambda ok: self._confirmed(plan, ok))

    def _confirmed(self, plan: ServicePlan, ok: bool | None) -> None:
        admin = self.ctx.service_admin
        if not ok:
            self._busy = False
            try:
                admin.record_cancelled(plan)
                self.app.notify(f"{plan.audit_action} {plan.unit} cancelled; nothing was run.")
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

    # ---- start / stop / restart

    def action_lifecycle(self) -> None:
        if not self._ready() or (unit := self._selected()) is None:
            return
        admin = self.ctx.service_admin
        self._in_worker(lambda: admin.options(unit), lambda result: self._options_ready(unit, *result))

    def _options_ready(self, unit: str, state: ServiceState | str, decisions: dict[str, Decision]) -> None:
        self._busy = False
        if isinstance(state, str):
            self.app.notify(f"The state of {unit} could not be read: {state}", severity="error", markup=False)
            return
        self.app.push_screen(LifecycleDialog(state, decisions), lambda action: self._lifecycle_chosen(unit, action))

    def _lifecycle_chosen(self, unit: str, action: str | None) -> None:
        if action is None:                  # chooser closed: nothing planned, nothing to audit
            return
        admin = self.ctx.service_admin
        self._in_worker(lambda: admin.plan(action, unit), self._plan_ready)

    # ---- enable / disable at boot

    def action_boot(self) -> None:
        if not self._ready() or (unit := self._selected()) is None:
            return
        admin = self.ctx.service_admin

        def work():
            state = admin.state(unit)
            action = "disable" if isinstance(state, ServiceState) and state.file_state == "enabled" else "enable"
            return admin.plan(action, unit)
        self._in_worker(work, self._plan_ready)

    # ---- details

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "services-table" or self._busy:
            return
        unit = str(event.row_key.value)
        if unit.endswith("@.service"):
            self.app.notify(f"{unit} is a template unit file; its instances have the details.", severity="warning")
            return
        admin = self.ctx.service_admin
        self._in_worker(lambda: (admin.state(unit), admin.status_text(unit)),
                        lambda result: self._details_ready(unit, *result))

    def _details_ready(self, unit: str, state: ServiceState | str, status: str) -> None:
        self._busy = False
        self.app.push_screen(ServiceDetailsScreen(unit, state, status))


class LifecycleDialog(ModalScreen[str | None]):
    """Start / Stop / Restart. Actions the policy refuses are shown disabled, with the reason."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, state: ServiceState, decisions: dict[str, Decision]) -> None:
        super().__init__()
        self._state = state
        self._decisions = decisions

    def compose(self) -> ComposeResult:
        state = self._state
        with Vertical(classes="dialog"):
            yield Label(fmt.sanitize(f"Service: {state.unit}"), classes="dialog-title", markup=False)
            yield Static(fmt.sanitize(f"{state.description or '-'}\nNow: {state.active}/{state.sub} · boot: "
                                      f"{state.file_state or 'n/a'}" + (" · protected" if is_protected(state.unit)
                                                                       else ""), keep_newlines=True), markup=False)
            options = []
            for action in LIFECYCLE:
                decision = self._decisions[action]
                reason = "" if decision.allowed else " — " + "; ".join(decision.reasons)
                options.append(Option(fmt.sanitize(LABELS[action] + reason), id=action, disabled=not decision.allowed))
            yield OptionList(*options, id="lifecycle-options")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        options = self.query_one("#lifecycle-options", OptionList)
        options.focus()
        enabled = [i for i, action in enumerate(LIFECYCLE) if self._decisions[action].allowed]
        options.highlighted = enabled[0] if enabled else None

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(event.option.id)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ServiceDetailsScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close"), Binding("q", "close", "Close", show=False)]

    def __init__(self, unit: str, state: ServiceState | str, status: str) -> None:
        super().__init__()
        self._unit, self._state, self._status = unit, state, status

    def compose(self) -> ComposeResult:
        text = Text()
        state = self._state
        if isinstance(state, str):
            text.append_text(fmt.unavailable(state))
        else:
            for label, value in (("Unit", state.unit), ("Description", state.description), ("Load", state.load),
                                 ("Active", f"{state.active} ({state.sub})"), ("Boot", state.file_state or "n/a"),
                                 ("Main PID", str(state.main_pid or "-")), ("Unit file", state.fragment or "-"),
                                 ("Manual start/stop", f"{'yes' if state.can_start else 'no'} / "
                                                       f"{'yes' if state.can_stop else 'no'}")):
                text.append(f"{label}: ", "bold").append_text(fmt.plain(value)).append("\n")
            if is_protected(state.unit):
                text.append("Protected: it cannot be stopped or disabled from PyOctopus.\n", "yellow")
        text.append("\nsystemctl status:\n", "bold")
        text.append_text(Text(fmt.sanitize(self._status, keep_newlines=True)))
        with Vertical(classes="dialog help-dialog"):
            yield Label(fmt.sanitize(f"Service details: {self._unit}"), classes="dialog-title", markup=False)
            with VerticalScroll(id="svc-details-body"):
                yield Static(text, id="svc-details-text")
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
