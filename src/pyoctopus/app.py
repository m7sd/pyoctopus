"""The PyOctopus Textual application: layout, navigation and session actions."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from pathlib import Path

from textual.app import App, ComposeResult, SuspendNotSupported, SystemCommand
from textual.binding import Binding
from textual.containers import Horizontal
from textual.message import Message
from textual.screen import Screen
from textual.widget import Widget
from textual.widgets import ContentSwitcher, Footer, Header, Label, ListItem, ListView, Static

from pyoctopus import __version__
from pyoctopus.context import AppContext
from pyoctopus.core.privilege import sudo_credentials_cached
from pyoctopus.core.results import Outcome
from pyoctopus.ui.errors import guarded
from pyoctopus.ui.format import sanitize
from pyoctopus.ui.modules import MODULE_IDS, MODULES
from pyoctopus.ui.screens.audit import AuditView
from pyoctopus.ui.screens.dashboard import DashboardView
from pyoctopus.ui.screens.live import LiveRefresh
from pyoctopus.ui.screens.monitoring import MonitoringView
from pyoctopus.ui.screens.placeholder import ModulePlaceholder
from pyoctopus.ui.screens.firewall import FirewallView
from pyoctopus.ui.screens.security import SecurityView
from pyoctopus.ui.screens.services import ServicesView
from pyoctopus.ui.screens.users import AccountsView
from pyoctopus.ui.widgets.brand import LOGO_PRESETS, NAME, TAGLINE, BrandHeader
from pyoctopus.ui.widgets.help import HelpScreen

log = logging.getLogger(__name__)

SUDO_EXPIRED = ("sudo refused a command: the cached credentials expired or were revoked. Press 'a' to "
                "authenticate again.")

LIVE_VIEWS = {"dashboard": DashboardView, "monitoring": MonitoringView, "users": AccountsView,
              "services": ServicesView, "firewall": FirewallView, "security": SecurityView,
              "audit": AuditView}


class ModuleMenu(ListView):
    """The sidebar. Same keys as ListView; the bindings are redeclared only so the footer shows them."""

    BINDINGS = [
        Binding("up", "cursor_up", "Move", key_display="↑↓"),
        Binding("down", "cursor_down", "Move", show=False),
        Binding("enter", "select_cursor", "Open", key_display="⏎"),
    ]


class PyOctopusApp(App):
    CSS_PATH = "ui/styles.tcss"
    TITLE = NAME
    SUB_TITLE = f"{TAGLINE} · v{__version__}"
    # Screen classes used by styles.tcss to fit 80x24 terminals (Ubuntu Server console, small SSH windows).
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (110, "-wide")]
    VERTICAL_BREAKPOINTS = [(0, "-short"), (30, "-tall")]

    # Single-character keys are safe while typing: a focused Input consumes printable keys before
    # these bindings are checked, and a modal dialog hides the app's bindings while it is open.
    BINDINGS = [
        *(Binding(m.key, f"show_module('{m.id}')", m.title, show=False) for m in MODULES),
        Binding("escape", "back", "Menu"),
        Binding("question_mark", "help", "Help", key_display="?"),
        Binding("a", "authenticate", "Sudo"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, context: AppContext) -> None:
        super().__init__()
        self.ctx = context
        self._authenticating = False        # 'a' checks sudo itself: a refusal there is not an expiry

    def _handle_exception(self, error: Exception) -> None:
        # Textual catches every uncaught exception (handlers, timers, workers) here,
        # renders it and exits with return_code 1; it never reaches cli.main().
        # This is private Textual API: textual is pinned to 8.2.x and
        # tests/ui/test_crash_handling.py fails if the hook stops being called.
        log.critical("Unhandled exception; PyOctopus is exiting",
                     exc_info=(type(error), error, error.__traceback__))
        super()._handle_exception(error)

    def notify(self, message: str, *, title: str = "", **kwargs) -> None:
        """Every notification is sanitised: messages often contain process names or command output."""
        super().notify(sanitize(message, keep_newlines=True), title=sanitize(title), **kwargs)

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static(self.banner_text(), id="banner", markup=False)
        with Horizontal(id="body"):
            yield ModuleMenu(
                *(ListItem(Label(f"{m.key}  {m.title}", markup=False), id=f"nav-{m.id}") for m in MODULES),
                id="nav",
            )
            with ContentSwitcher(id="content", initial=MODULES[0].id):
                for module in MODULES:
                    view = LIVE_VIEWS.get(module.id)
                    yield view(self.ctx) if view else ModulePlaceholder(module)
        yield Footer(compact=True, show_command_palette=False)  # Ctrl+P still works; listed in help (?)

    def on_mount(self) -> None:
        self.ctx.sudo_lost_listeners.append(self._sudo_lost)
        # Start in the module menu with the Dashboard open: no splash screen to wait through.
        self.query_one("#nav", ListView).focus()
        self._activate_live_views(MODULES[0].id)
        for check in self.ctx.preflight:
            if check.status != "ok":
                self.notify(check.message, title="Preflight", markup=False,
                            severity="error" if check.status == "error" else "warning")

    def on_unmount(self) -> None:
        if self._sudo_lost in self.ctx.sudo_lost_listeners:
            self.ctx.sudo_lost_listeners.remove(self._sudo_lost)

    def banner_text(self) -> str:
        p = self.ctx.privileges
        db_path = str(self.ctx.settings.db_path)
        home = str(Path.home())
        if db_path.startswith(home + "/"):
            db_path = "~" + db_path[len(home):]
        return sanitize(f"Host: {p.hostname} | User: {p.user} | Privilege: {p.label} | DB: {db_path}")

    def refresh_banner(self) -> None:
        self.query_one("#banner", Static).update(self.banner_text())

    @property
    def current_module(self) -> str | None:
        return self.query_one("#content", ContentSwitcher).current

    def action_show_module(self, module_id: str) -> None:
        """Open a module and move the keyboard focus into it (Esc returns to the menu)."""
        if module_id not in MODULE_IDS:
            return
        switcher = self.query_one("#content", ContentSwitcher)
        switcher.current = module_id
        nav = self.query_one("#nav", ListView)
        nav.index = MODULE_IDS.index(module_id)
        self._activate_live_views(module_id)
        self._focus_first(switcher.get_child_by_id(module_id))

    @staticmethod
    def _focus_first(container: Widget) -> None:
        # A view may name its first focus stop (e.g. its table rather than a filter field, which would
        # otherwise swallow the next number key as text).
        initial = getattr(container, "initial_focus", None)
        if initial:
            container.query_one(initial).focus()
            return
        if container.focusable:
            container.focus()
            return
        target = next((w for w in container.query("*") if w.focusable), None)
        if target is not None:
            target.focus()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "back":
            # Hidden (and inert) while the menu already has focus, or while it is not on screen.
            nav = self.screen.query("#nav")
            return bool(nav) and self.focused is not nav.first()
        return True

    def action_back(self) -> None:
        self.query_one("#nav", ListView).focus()

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def get_system_commands(self, screen: Screen) -> Iterable[SystemCommand]:
        yield from super().get_system_commands(screen)
        yield SystemCommand("Cycle logo colors", "Show the PyOctopus logo in the next color preset",
                            self.action_cycle_logo_colors)

    def action_cycle_logo_colors(self) -> None:
        """Next logo colour preset (clicking the logo, or Ctrl+P). Cosmetic, for this session only:
        no key binding, so the footer and the shortcuts stay as they are."""
        brand = self.query_one(BrandHeader)
        index = LOGO_PRESETS.index(brand.preset) if brand.preset in LOGO_PRESETS else -1
        preset = LOGO_PRESETS[(index + 1) % len(LOGO_PRESETS)]
        brand.show_preset(preset)
        self.notify(f"Logo colors: {preset.name}", timeout=2)

    def _activate_live_views(self, visible_id: str) -> None:
        """Refresh only the visible live view; pause the others."""
        for view in self.query(".live-view"):
            if isinstance(view, LiveRefresh):
                if view.id == visible_id:
                    view.start_refresh()
                else:
                    view.stop_refresh()

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.item.id and event.item.id.startswith("nav-"):
            self.action_show_module(event.item.id.removeprefix("nav-"))

    @guarded
    def action_authenticate(self) -> None:
        """Suspend the TUI so sudo can ask for the password on the real terminal."""
        runner = self.ctx.runner
        if runner.is_root:
            self.notify("Already running as root.", severity="warning")
            return
        with self.ctx.audit.record(module="system", action="session.sudo_authenticate",
                                   command=["sudo", "-v"], privileged=True) as entry:
            try:
                with self.suspend():
                    print("PyOctopus: sudo will ask for your password (PyOctopus never sees it).")
                    ok = runner.refresh_sudo_credentials()
            except SuspendNotSupported:
                entry.finish_outcome(Outcome.ERROR, "Terminal suspension not supported in this environment.")
                self.notify("Cannot suspend here. Run 'sudo -v' in a shell, then press 'a' again.",
                            severity="error")
                return
            entry.finish_outcome(Outcome.SUCCESS if ok else Outcome.DENIED,
                                 None if ok else "sudo authentication failed or was cancelled.")
        self._authenticating = True
        try:
            cached = ok and sudo_credentials_cached(runner)
        finally:
            self._authenticating = False
        self.ctx.set_sudo_cached(cached)
        self._privileges_changed()
        if self.ctx.privileges.sudo_cached:
            self.notify("sudo credentials cached.", title="Authenticated")
        else:
            self.notify("sudo authentication failed.", title="Not authenticated", severity="error")

    def _privileges_changed(self) -> None:
        """The sudo state changed: update the header and every view that shows sudo-only data."""
        self.refresh_banner()
        self.query_one(DashboardView).refresh_now()
        self.query_one(AccountsView).privileges_changed()
        self.query_one(FirewallView).refresh_now()
        self.query_one(SecurityView).invalidate()       # sshd -T and the live firewall state need sudo

    class SudoExpired(Message):
        """Posted (from any thread) when sudo refused a command because its credentials expired."""

    def _sudo_lost(self) -> None:
        """AppContext listener, called on whichever thread ran the command. post_message is thread-safe
        and never blocks, so a worker is never left waiting for a UI that is shutting down."""
        if self._authenticating:
            return                                      # action_authenticate reports the result itself
        self.post_message(self.SudoExpired())

    def on_py_octopus_app_sudo_expired(self, message: SudoExpired) -> None:
        self.sudo_expired()

    def sudo_expired(self) -> None:
        if self.ctx.sudo_available:
            return                                      # authenticated again in the meantime
        self._privileges_changed()
        self.notify(SUDO_EXPIRED, title="sudo expired", severity="warning")
