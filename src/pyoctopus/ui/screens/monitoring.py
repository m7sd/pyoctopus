"""System Monitoring: detailed live views. Only the visible tab is collected on each refresh."""

from __future__ import annotations

import logging
from typing import Any, Self

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import DataTable, Input, Static, TabbedContent, TabPane
from textual.widgets.data_table import CellDoesNotExist
from textual.worker import Worker, WorkerState

from pyoctopus.context import AppContext
from pyoctopus.core.errors import DatabaseError, ValidationError
from pyoctopus.core.results import ActionResult
from pyoctopus.services.alerts import AlertUpdate, CpuStatus
from pyoctopus.services.monitoring import (
    ConnectionStats,
    CpuStats,
    DiskStats,
    MemoryStats,
    NetworkStats,
    ProcessInfo,
    ProcessStats,
    SessionStats,
    TerminationPlan,
)
from pyoctopus.ui import format as fmt
from pyoctopus.ui.errors import guarded, notify_result
from pyoctopus.ui.screens.live import LiveRefresh, notify_alerts
from pyoctopus.ui.widgets.dialogs import ConfirmDialog

log = logging.getLogger(__name__)

SECTIONS = (("cpu", "CPU"), ("memory", "Memory"), ("disks", "Disks"), ("network", "Network"),
            ("connections", "Connections"), ("processes", "Processes"), ("sessions", "Sessions"))
COLUMNS = {
    "cpu": ("Core", "Usage"),
    "memory": ("Type", "Usage", "Used", "Total", "Available"),
    "disks": ("Mount", "Device", "Type", "Size", "Used", "Free", "Usage"),
    "network": ("Interface", "State", "Addresses", "RX/s", "TX/s", "RX total", "TX total"),
    "connections": ("Proto", "Local", "Remote", "State", "PID", "Process"),
    "processes": ("PID", "Name", "User", "CPU %", "Mem %", "RSS", "Status"),
    "sessions": ("User", "Terminal / seat", "Host", "Since", "Class"),
}
SORTS = ("cpu", "memory", "pid", "name")
PROCESS_ROW_LIMIT = 300
TERMINATE_GROUP = "terminate-process"


def _sort_key(sort: str):
    if sort == "cpu":
        return lambda p: (p.cpu_percent is None, -(p.cpu_percent or 0.0), p.pid)
    if sort == "memory":
        return lambda p: (p.memory_percent is None, -(p.memory_percent or 0.0), p.pid)
    if sort == "name":
        return lambda p: ((p.name or "").lower(), p.pid)
    return lambda p: p.pid


def filter_processes(processes: tuple[ProcessInfo, ...], query: str) -> list[ProcessInfo]:
    query = query.strip().lower()
    if not query:
        return list(processes)
    return [p for p in processes
            if query in (p.name or "").lower() or query in (p.username or "").lower() or query == str(p.pid)]


def summarize_addresses(addresses: tuple[tuple[str, str], ...]) -> str:
    """IPv4 addresses in full; IPv6 as a count, because they would push the rate columns off-screen."""
    ipv4 = [addr for family, addr in addresses if family == "IPv4"]
    ipv6 = [addr for family, addr in addresses if family == "IPv6"]
    parts = list(ipv4)
    if ipv6:
        parts.append(ipv6[0] if not ipv4 and len(ipv6) == 1 else f"+{len(ipv6)} IPv6")
    return ", ".join(parts) or "-"


class LiveTable(DataTable):
    """A DataTable that keeps its scroll position when its rows are rebuilt on each refresh.

    clear() scrolls back to the top, and the new rows are measured only when the table is next
    idle (scrolling earlier is clamped to the empty table). This handler runs before DataTable's
    own idle handler, so the saved position is restored after the following screen refresh, which
    also comes after DataTable's "scroll the cursor into view" step. Without this, every refresh
    would undo mouse-wheel scrolling.
    """

    _saved_scroll: tuple[float, float] | None = None

    def clear(self, columns: bool = False) -> Self:
        if self._saved_scroll is None and (self.scroll_x or self.scroll_y):
            self._saved_scroll = (self.scroll_x, self.scroll_y)
        return super().clear(columns)

    def on_idle(self, event: events.Idle) -> None:
        if self._saved_scroll is not None:
            x, y = self._saved_scroll
            self._saved_scroll = None
            self.call_after_refresh(self.scroll_to, x, y, animate=False)


class MonitoringView(LiveRefresh, Vertical):
    BINDINGS = [
        Binding("right_square_bracket", "next_section", "Section", key_display="[ ]"),
        Binding("left_square_bracket", "previous_section", "Previous section", show=False),
        Binding("slash", "filter", "Filter", key_display="/"),
        Binding("s", "cycle_sort", "Sort"),
        Binding("t", "terminate", "Terminate"),
        Binding("escape", "leave_filter", "List"),
    ]
    PROCESS_ONLY_ACTIONS = frozenset({"cycle_sort", "terminate"})

    def __init__(self, ctx: AppContext) -> None:
        super().__init__(id="monitoring", classes="live-view")
        self.ctx = ctx
        self.refresh_interval = ctx.settings.refresh_interval
        self.section = "cpu"
        self.sort = "cpu"
        self._processes: ProcessStats | None = None
        self._row_processes: dict[str, ProcessInfo] = {}
        self._terminating = False
        self._cpu_status: CpuStatus | None = None

    def compose(self) -> ComposeResult:
        yield Static("System Monitoring", classes="module-title")
        yield Static("", id="mon-status", classes="status-line")
        with TabbedContent(initial="tab-cpu", id="mon-tabs"):
            for key, title in SECTIONS:
                with TabPane(title, id=f"tab-{key}"):
                    yield Static("", id=f"{key}-summary", classes="section-summary")
                    if key == "processes":
                        yield Input(placeholder="Filter by name, user or PID", id="proc-filter")
                    yield LiveTable(id=f"{key}-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        for key, columns in COLUMNS.items():
            self.query_one(f"#{key}-table", DataTable).add_columns(*columns)

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        self.section = (event.pane.id or "tab-cpu").removeprefix("tab-")
        self.refresh_bindings()
        self.refresh_now()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        # Sort and terminate are offered (and shown in the footer) only on the Processes tab.
        if action in self.PROCESS_ONLY_ACTIONS:
            return self.section == "processes"
        # Esc leaves the filter; elsewhere this binding steps aside so Esc reaches the app (menu).
        if action == "leave_filter":
            return self.app.focused is self.query_one("#proc-filter", Input)
        return True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "proc-filter" and self._processes is not None:
            self._render_processes(self._processes)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "proc-filter":
            self.query_one("#processes-table", DataTable).focus()

    # ---- worker thread

    def collect(self) -> tuple[str, Any, AlertUpdate | None]:
        section = self.section
        monitor = self.ctx.monitor
        data = getattr(monitor, section)()
        alerts = None
        if section == "cpu" and isinstance(data, CpuStats):
            alerts = self.ctx.alerter.evaluate({"cpu": data.percent})
        elif section == "memory" and isinstance(data, MemoryStats):
            alerts = self.ctx.alerter.evaluate({"memory": data.percent})
        elif section == "disks" and isinstance(data, DiskStats):
            alerts = self.ctx.alerter.evaluate({f"disk:{d.mountpoint}": d.percent for d in data.disks})
        return section, data, alerts

    # ---- UI thread

    def apply(self, result: tuple[str, Any, AlertUpdate | None]) -> None:
        section, data, alerts = result
        if section == "cpu" and alerts is not None:
            self._cpu_status = alerts.cpu
        # Redrawing clears the table, which moves its cursor back to the first row; put it back so a
        # periodic refresh does not undo keyboard navigation. (Processes restore the selection by PID.)
        table = self.query_one(f"#{section}-table", DataTable)
        cursor_row = table.cursor_row
        getattr(self, f"_render_{section}")(data)
        if section != "processes" and 0 < cursor_row < table.row_count:
            table.move_cursor(row=cursor_row, scroll=False)
        self.discard(result)
        title = dict(SECTIONS)[section]
        self.query_one("#mon-status", Static).update(
            Text(f"{title} · updated {fmt.local_time_now()} · refresh every {self.refresh_interval:g} s", "dim"))

    def discard(self, result: tuple[str, Any, AlertUpdate | None]) -> None:
        notify_alerts(self, result[2])

    def apply_error(self, error: BaseException) -> None:
        self.query_one("#mon-status", Static).update(
            fmt.unavailable(f"refresh failed ({type(error).__name__}: {error}); see the diagnostic log."))

    def _summary(self, key: str, *parts: Text | str | None) -> None:
        text = Text()
        for part in parts:
            if not part:
                continue
            if text:
                text.append("\n")
            text.append_text(part if isinstance(part, Text) else Text(fmt.sanitize(part), style="dim"))
        self.query_one(f"#{key}-summary", Static).update(text)

    def _table(self, key: str) -> DataTable:
        table = self.query_one(f"#{key}-table", DataTable)
        table.clear()
        return table

    def _render_cpu(self, cpu: CpuStats) -> None:
        table = self._table("cpu")
        if cpu.error:
            self._summary("cpu", fmt.unavailable(cpu.error))
            return
        load = ("Load average (1/5/15 min): " + " ".join(f"{v:.2f}" for v in cpu.load_average)
                if cpu.load_average else None)
        cores = f"Logical cores: {cpu.logical_cores or fmt.NA} · physical cores: {cpu.physical_cores or fmt.NA}"
        self._summary("cpu", Text("Total ").append_text(fmt.bar(cpu.percent, 30)), fmt.cpu_status(self._cpu_status),
                      load, cores, *cpu.notes)
        for index, value in enumerate(cpu.per_core):
            table.add_row(fmt.plain(f"cpu{index}"), fmt.bar(value, 30))

    def _render_memory(self, mem: MemoryStats) -> None:
        table = self._table("memory")
        if mem.error:
            self._summary("memory", fmt.unavailable(mem.error))
            return
        self._summary("memory", *mem.notes)
        table.add_row(fmt.plain("RAM"), fmt.bar(mem.percent), fmt.plain(fmt.human_bytes(mem.used)),
                      fmt.plain(fmt.human_bytes(mem.total)), fmt.plain(fmt.human_bytes(mem.available)))
        if mem.swap_total is not None:
            table.add_row(fmt.plain("Swap"), fmt.bar(mem.swap_percent), fmt.plain(fmt.human_bytes(mem.swap_used)),
                          fmt.plain(fmt.human_bytes(mem.swap_total)), fmt.plain(fmt.NA))

    def _render_disks(self, disks: DiskStats) -> None:
        table = self._table("disks")
        if disks.error:
            self._summary("disks", fmt.unavailable(disks.error))
            return
        self._summary("disks", "Pseudo-filesystems (tmpfs, overlay, squashfs/Snap images …) are hidden.")
        for d in disks.disks:
            if d.error:
                table.add_row(fmt.plain(d.mountpoint), fmt.plain(d.device), fmt.plain(d.fstype),
                              fmt.unavailable(d.error), "", "", "")
                continue
            table.add_row(fmt.plain(d.mountpoint), fmt.plain(d.device), fmt.plain(d.fstype),
                          fmt.plain(fmt.human_bytes(d.total)), fmt.plain(fmt.human_bytes(d.used)),
                          fmt.plain(fmt.human_bytes(d.free)), fmt.bar(d.percent, 15))

    def _render_network(self, net: NetworkStats) -> None:
        table = self._table("network")
        if net.error:
            self._summary("network", fmt.unavailable(net.error), *net.notes)
            return
        self._summary("network", *net.notes)
        for iface in net.interfaces:
            state = {True: Text("up", "green"), False: Text("down", "red")}.get(iface.is_up, Text(fmt.NA, "dim"))
            addresses = summarize_addresses(iface.addresses)
            table.add_row(fmt.plain(iface.name), state, fmt.plain(addresses), fmt.plain(fmt.human_rate(iface.rx_rate)),
                          fmt.plain(fmt.human_rate(iface.tx_rate)), fmt.plain(fmt.human_bytes(iface.rx_total)),
                          fmt.plain(fmt.human_bytes(iface.tx_total)))

    def _render_connections(self, conns: ConnectionStats) -> None:
        table = self._table("connections")
        if conns.error:
            self._summary("connections", fmt.unavailable(conns.error))
            return
        self._summary("connections", f"{conns.total} connection(s); listening sockets first.", *conns.notes)
        for c in conns.connections:
            table.add_row(fmt.plain(c.proto), fmt.plain(c.local), fmt.plain(c.remote or "-"), fmt.plain(c.status),
                          fmt.plain(c.pid if c.pid is not None else "-"), fmt.plain(c.process or "-"))

    def _render_processes(self, procs: ProcessStats) -> None:
        self._processes = procs
        table = self.query_one("#processes-table", DataTable)
        selected_key = self._selected_row_key(table)
        table.clear()
        self._row_processes = {}
        if procs.error:
            self._summary("processes", fmt.unavailable(procs.error))
            return
        query = self.query_one("#proc-filter", Input).value
        rows = sorted(filter_processes(procs.processes, query), key=_sort_key(self.sort))
        shown = rows[:PROCESS_ROW_LIMIT]
        summary = f"{len(rows)} of {len(procs.processes)} process(es) · sorted by {self.sort} (s) · terminate: t"
        if len(rows) > len(shown):
            summary += f" · showing first {len(shown)}"
        self._summary("processes", summary, *procs.notes)
        for p in shown:
            key = f"{p.pid}:{p.create_time}"
            self._row_processes[key] = p
            table.add_row(fmt.plain(p.pid), fmt.plain(p.name or fmt.NA), fmt.plain(p.username or fmt.NA),
                          fmt.plain(fmt.percent(p.cpu_percent)), fmt.plain(fmt.percent(p.memory_percent)),
                          fmt.plain(fmt.human_bytes(p.rss)), fmt.plain(p.status or fmt.NA), key=key)
        if selected_key in self._row_processes:
            table.move_cursor(row=table.get_row_index(selected_key), scroll=False)

    def _render_sessions(self, sessions: SessionStats) -> None:
        table = self._table("sessions")
        if sessions.error:
            self._summary("sessions", fmt.unavailable(sessions.error), *sessions.notes)
            return
        self._summary("sessions", f"{sessions.count} session(s) · source: {sessions.source}", *sessions.notes)
        for s in sessions.sessions:
            table.add_row(fmt.plain(s.user or fmt.NA), fmt.plain(s.terminal or "-"), fmt.plain(s.host or "-"),
                          fmt.plain(fmt.epoch_time(s.started) if s.started else "-"),
                          fmt.plain(s.session_class or "-"))

    @staticmethod
    def _selected_row_key(table: DataTable) -> str | None:
        if table.row_count == 0:
            return None
        try:
            return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        except CellDoesNotExist:
            return None

    # ---- actions

    def _show_section(self, key: str) -> None:
        focus_was_in_pane = self.app.focused is not None and self.app.focused in self.query("TabPane *")
        self.query_one("#mon-tabs", TabbedContent).active = f"tab-{key}"
        if focus_was_in_pane:
            # The focused widget is now hidden; Textual would refocus one in the hidden pane, which makes
            # TabbedContent switch straight back (Stage 4.2 finding). Keep focus on the new section's table.
            self.query_one(f"#{key}-table", DataTable).focus()

    def _step_section(self, step: int) -> None:
        keys = [key for key, _ in SECTIONS]
        self._show_section(keys[(keys.index(self.section) + step) % len(keys)])

    def action_next_section(self) -> None:
        self._step_section(1)

    def action_previous_section(self) -> None:
        self._step_section(-1)

    def action_filter(self) -> None:
        self._show_section("processes")
        self.query_one("#proc-filter", Input).focus()

    def action_leave_filter(self) -> None:
        self.query_one("#processes-table", DataTable).focus()

    def action_cycle_sort(self) -> None:
        self.sort = SORTS[(SORTS.index(self.sort) + 1) % len(SORTS)]
        if self._processes is not None:
            self._render_processes(self._processes)

    def selected_process(self) -> ProcessInfo | None:
        if self.section != "processes":
            return None
        key = self._selected_row_key(self.query_one("#processes-table", DataTable))
        return self._row_processes.get(key) if key else None

    @guarded
    def action_terminate(self) -> None:
        if self._terminating:
            self.app.notify("A termination is already in progress.", severity="warning")
            return
        process = self.selected_process()
        if process is None:
            self.app.notify("Open the Processes tab and select a process first.", severity="warning")
            return
        try:
            plan = self.ctx.terminator.prepare(process.pid, process.create_time)
        except ValidationError as exc:
            self.app.notify(str(exc), title="Not allowed", severity="error", markup=False)
            return
        self.app.push_screen(self._confirm_dialog(plan), lambda confirmed: self._on_confirm(plan, confirmed))

    def _confirm_dialog(self, plan: TerminationPlan) -> ConfirmDialog:
        # Sanitised without newlines so a crafted process name cannot add fake lines such as "Command: ...".
        name, owner = fmt.sanitize(plan.name), fmt.sanitize(plan.username or "unknown")
        lines = [f"Send SIGTERM to process {plan.pid} ({name}), owned by {owner}?"]
        lines += plan.warnings
        if plan.method == "psutil":
            lines.append("You own this process, so the signal is sent directly without sudo.")
            command = None
        else:
            lines.append("This process belongs to another user, so the fixed command below is run through sudo.")
            command = ["sudo", "-n", "--", *plan.command] if not self.ctx.runner.is_root else list(plan.command)
        lines.append("PyOctopus then checks for up to 3 seconds that this exact process has exited.")
        return ConfirmDialog("Terminate process", "\n".join(lines), command=command,
                             confirm_label="Terminate", danger=True)

    def _on_confirm(self, plan: TerminationPlan, confirmed: bool | None) -> None:
        if not confirmed:
            try:
                self.ctx.terminator.record_cancelled(plan)
                self.app.notify(f"Termination of process {plan.pid} cancelled; nothing was sent.")
            except DatabaseError as exc:
                self.app.notify(f"Cancelled; nothing was sent. The cancellation could not be audited: {exc}",
                                severity="error", markup=False)
            return
        self._terminating = True
        self.run_worker(lambda: self.ctx.terminator.terminate(plan), name=TERMINATE_GROUP, group=TERMINATE_GROUP,
                        thread=True, exit_on_error=False)

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        # Refresh workers are handled by LiveRefresh.on_worker_state_changed, which Textual calls
        # itself (it runs the handler of every class in the MRO). Calling it here as well applied
        # each refresh twice, so every alert pop-up appeared twice.
        if event.worker.group != TERMINATE_GROUP:
            return
        if event.state is WorkerState.SUCCESS:
            self._terminating = False
            result: ActionResult = event.worker.result
            notify_result(self.app, result)
            self.refresh_now()
        elif event.state is WorkerState.ERROR:
            self._terminating = False
            log.error("Process termination failed unexpectedly", exc_info=event.worker.error)
            self.app.notify(f"Termination failed unexpectedly: {event.worker.error}. The audit entry records "
                            "the error; check whether the process is still running.", severity="error",
                            markup=False)
        elif event.state is WorkerState.CANCELLED:
            self._terminating = False
