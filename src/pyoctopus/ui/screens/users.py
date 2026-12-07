"""User & Access (module 3): Users and Groups (Stage 4.2), and user creation (Stage 4.3).

Public account information (/etc/passwd, /etc/group, login.defs) is always shown without sudo.
Password lock state and account expiry need root; they are read only when sudo is already
authenticated, never by prompting, and only when first shown, on 'r', or after the sudo state
changes, because every sudo call is written to the system auth log. Until then the columns say
"needs sudo", which is never presented as "unlocked" or "never expires".

Account changes on the Users tab (each: a plan built in a worker, a confirmation that shows the
exact command, then AccountAdmin.execute, which re-checks the policy against freshly read data):

* 'c' create a user (Stage 4.3);
* 'l' lock / unlock the password, disable / enable the account (Stage 4.4);
* 'd' or Delete: delete the account (Stage 4.4). The operator must type the account name; removing
  the home directory is a separate opt-in that also needs the home path typed;
* 'g' add to / remove from a supplementary group, 's' grant / revoke sudo-group membership (Stage 4.5);
* 'k' list, add and remove SSH public keys in ~/.ssh/authorized_keys (Stage 4.6);
* 'p' set a password (Stage 8.2): after confirming, the TUI is suspended and 'sudo -k -- passwd -- USER'
  runs on the real terminal. sudo asks for the administrator's own password first (cached credentials
  are ignored), then passwd asks for the new one twice; PyOctopus never sees either. After creating a
  user, PyOctopus offers to set its password the same way.

On the Groups tab (Stage 8.2): 'c' create a group (groupadd), 'd' delete the selected group (groupdel,
after typing its name).

These per-account keys are listed in a hint line on the Users tab (and in '?' help) rather than in
the footer, which must still fit 80 columns.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, replace

from rich.text import Text
from textual.app import ComposeResult, SuspendNotSupported
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Input,
    Label,
    OptionList,
    Select,
    Static,
    TabbedContent,
    TabPane,
)
from textual.widgets.option_list import Option
from textual.widgets.data_table import CellDoesNotExist
from textual.worker import Worker, WorkerState

from pyoctopus.context import AppContext
from pyoctopus.core.command_rules import BLOCKED_GROUPS
from pyoctopus.core.errors import DatabaseError, ValidationError
from pyoctopus.core.results import ActionResult
from pyoctopus.core.validators import (
    MAX_ACCOUNT_NAME,
    MAX_GECOS_LENGTH,
    validate_gecos,
    validate_group_name,
    validate_username,
)
from pyoctopus.services.account_policy import ADMIN_GROUPS, PRIVILEGED_GROUPS, SUDO_GROUP
from pyoctopus.services.accounts import NOLOGIN_SHELLS, AccountSnapshot, LocalUser, PrivilegedRead
from pyoctopus.services.group_admin import SUDO_NEEDED as GROUP_SUDO_NEEDED
from pyoctopus.services.group_admin import GroupPlan, GroupPlanOutcome
from pyoctopus.ui import format as fmt
from pyoctopus.ui.screens.live import LiveRefresh
from pyoctopus.services.user_admin import (
    REAUTH_NOTE,
    RESERVED_NAMES,
    RESERVED_PREFIXES,
    STATE_ACTIONS,
    STATE_LABELS,
    SUDO_NEEDED,
    SUDO_REQUIRED,
    AccountPlan,
    AccountState,
    PlanOutcome,
    deletion_notes,
    group_choices,
    state_action_problem,
)
from pyoctopus.services.ssh_keys import KeyListing, parse_public_key
from pyoctopus.ui.errors import notify_result
from pyoctopus.ui.screens.monitoring import LiveTable
from pyoctopus.ui.widgets.dialogs import ConfirmDialog, InputDialog

# Security-relevant columns first, so they are visible on an 80-column terminal without scrolling.
USER_COLUMNS = ("User", "UID", "Type", "Password", "Expiry", "Primary", "Groups", "Home", "Shell")
GROUP_COLUMNS = ("Group", "GID", "Members", "Notes")
TABS = ("users", "groups")
NAME_WIDTH, GROUPS_WIDTH, HOME_WIDTH, SHELL_WIDTH, MEMBERS_WIDTH, NOTES_WIDTH = 20, 28, 22, 18, 36, 30
PASSWORD_LABELS = {"P": ("usable", ""), "L": ("locked", "yellow"), "NP": ("no password", "red"),
                   "?": ("unrecognised", "yellow")}
NEEDS_SUDO = "needs sudo"
# Effective permissions (details): what membership of these groups lets an account do, worst first.
GROUP_CAPABILITIES = {
    "root": ("the root group: owns many system files", "red"),
    "shadow": ("reads the password hashes in /etc/shadow", "red"),
    "disk": ("raw access to the disks: equivalent to root", "red"),
    "kmem": ("reads kernel memory: equivalent to root", "red"),
    "docker": ("controls Docker: equivalent to root", "red"),
    "lxd": ("controls LXD containers: equivalent to root", "red"),
    "incus-admin": ("controls Incus containers: equivalent to root", "red"),
    "libvirt": ("controls virtual machines and their disks: equivalent to root", "red"),
    "sudo": ("may use sudo through the default rule (Sudo rules above show what is granted)", "yellow"),
    "admin": ("may use sudo through the default rule (Sudo rules above show what is granted)", "yellow"),
    "adm": ("reads the system logs in /var/log, which may hold sensitive data", "yellow"),
    "systemd-journal": ("reads the full system journal", "yellow"),
}
SUDO_RULES_PENDING = "reading…"


ACCOUNT_GROUP = "account-change"
# Only on the Users tab. 'c' and 'd' work on both tabs (users, or groups on the Groups tab).
USER_ACTIONS = ("account_state", "group_membership", "sudo_access", "ssh_keys", "set_password")
ACTION_HINT = "c new p passwd l lock d del g grp s sudo k keys ⏎ info"   # 54 characters: fits 80 columns
GROUP_HINT = "c new group  d delete group  / filter"
PASSWORD_WORDS = {"P": "usable", "L": "locked", "NP": "no password", "?": "unrecognised"}


@dataclass(frozen=True)
class CreateRequest:
    username: str
    login_shell: str
    comment: str = ""


@dataclass
class AccountsData:
    snapshot: AccountSnapshot
    sudo: bool
    passwords: PrivilegedRead | None = None          # None: not re-read this time, keep the previous
    expiry: dict[str, PrivilegedRead] | None = None


def filter_users(snapshot: AccountSnapshot, query: str) -> list[LocalUser]:
    query = query.strip().lower()
    users = sorted(snapshot.users, key=lambda u: (not snapshot.is_human(u), u.uid, u.name))
    if not query:
        return users
    return [u for u in users
            if query in u.name.lower() or query == str(u.uid) or query in u.shell.lower()
            or query in u.comment.lower() or any(query in g.lower() for g in snapshot.groups_of(u.name))]


def group_note(snapshot: AccountSnapshot, name: str, gid: int) -> Text:
    if name in BLOCKED_GROUPS:
        return Text("root-equivalent (blocked)", "red")
    if name in ADMIN_GROUPS:
        return Text("sudo via default rule (unverified)", "yellow")
    if name in PRIVILEGED_GROUPS:
        reason = PRIVILEGED_GROUPS[name]
        return fmt.clip("root-equivalent" if "equivalent to root" in reason else reason, NOTES_WIDTH, "yellow")
    owner = snapshot.user(name)
    if owner is not None and owner.gid == gid:
        return Text("user's private group", "dim")
    regular = snapshot.uid_range.minimum <= gid <= snapshot.uid_range.maximum
    return Text("regular" if regular else "system", "dim")


class DetailsTable(LiveTable):
    """The users table: Enter (or a click on the selected row) opens the details."""

    BINDINGS = [Binding("enter", "select_cursor", "Details", key_display="⏎")]


class AccountsView(LiveRefresh, Vertical):
    BINDINGS = [
        Binding("right_square_bracket", "next_tab", "Tab", key_display="[ ]"),
        Binding("left_square_bracket", "previous_tab", "Previous tab", show=False),
        Binding("slash", "filter", "Filter", key_display="/"),
        # The per-account keys are shown in the Users tab's hint line, not the footer (80 columns).
        Binding("r", "reload", "Refresh", show=False),
        Binding("c", "create_user", "New user", show=False),
        Binding("l", "account_state", "Lock/disable", show=False),
        Binding("d", "delete_user", "Delete", show=False),
        Binding("delete", "delete_user", "Delete user", show=False),
        Binding("g", "group_membership", "Groups", show=False),
        Binding("s", "sudo_access", "Sudo access", show=False),
        Binding("k", "ssh_keys", "SSH keys", show=False),
        Binding("p", "set_password", "Password", show=False),
        Binding("escape", "leave_filter", "List"),
    ]
    FILTERS = {"users": "#user-filter", "groups": "#group-filter"}
    TABLES = {"users": "#users-table", "groups": "#groups-table"}

    def __init__(self, ctx: AppContext) -> None:
        super().__init__(id="users", classes="live-view")
        self.ctx = ctx
        self.refresh_interval = 60.0         # re-reads only the world-readable files
        self.tab = "users"
        self.snapshot: AccountSnapshot | None = None
        self._passwords = PrivilegedRead(error="Not read yet.")
        self._expiry: dict[str, PrivilegedRead] = {}
        self._privileged_due = True
        self._privileged_sudo: bool | None = None
        self._account_busy = False         # one account change (form → confirm → run) at a time
        self._continuations: dict[Worker, object] = {}

    def compose(self) -> ComposeResult:
        yield Static("User & Access", classes="module-title")
        yield Static("", id="acct-status")
        with TabbedContent(initial="tab-users", id="acct-tabs"):
            with TabPane("Users", id="tab-users"):
                yield Static(ACTION_HINT, id="user-actions", markup=False)
                yield Input(placeholder="/ Filter by name, UID, group or shell", id="user-filter", compact=True)
                yield DetailsTable(id="users-table", cursor_type="row", zebra_stripes=True)
            with TabPane("Groups", id="tab-groups"):
                yield Static(GROUP_HINT, id="group-actions", markup=False)
                yield Input(placeholder="/ Filter by group, GID or member", id="group-filter", compact=True)
                yield LiveTable(id="groups-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        self.query_one("#users-table", DataTable).add_columns(*USER_COLUMNS)
        self.query_one("#groups-table", DataTable).add_columns(*GROUP_COLUMNS)

    def invalidate_privileged(self) -> None:
        """Re-read password and expiry state on the next refresh (e.g. after sudo authentication)."""
        self._privileged_due = True

    def privileges_changed(self) -> None:
        """The sudo state changed (authenticated, or the credentials expired). Without sudo, the password
        and expiry values read earlier are dropped at once, so they are never shown as current."""
        self.invalidate_privileged()
        if not self.ctx.sudo_available:
            self._forget_privileged()
            if self.snapshot is not None:
                self._render_users()
                self._render_status()
        self.refresh_now()          # no-op unless the view is visible; otherwise read when next shown

    def _forget_privileged(self) -> None:
        self._passwords = PrivilegedRead(error=self.ctx.accounts.password_states(False).error)
        self._expiry = {}
        self._privileged_sudo = False

    # ---- worker thread

    def collect(self) -> AccountsData:
        accounts = self.ctx.accounts
        snapshot = accounts.snapshot()
        sudo = self.ctx.sudo_available
        if not (self._privileged_due or sudo != self._privileged_sudo):
            return AccountsData(snapshot, sudo)
        passwords = accounts.password_states(sudo)
        expiry = {}
        if passwords.error is None:
            expiry = {u.name: accounts.expiry(u.name, sudo) for u in snapshot.users if snapshot.is_human(u)}
        return AccountsData(snapshot, sudo, passwords, expiry)

    # ---- UI thread

    def apply(self, data: AccountsData) -> None:
        self.snapshot = data.snapshot
        if data.passwords is not None and data.sudo and not self.ctx.sudo_available:
            # sudo expired while these were read (some reads were refused): show none of them as current.
            self._forget_privileged()
            self._privileged_due = True
        elif data.passwords is not None:
            self._passwords, self._expiry = data.passwords, data.expiry or {}
            self._privileged_due, self._privileged_sudo = False, data.sudo
        self._render_users()
        self._render_groups()
        self._render_status()

    def apply_error(self, error: BaseException) -> None:
        self.query_one("#acct-status", Static).update(
            fmt.unavailable(f"account refresh failed ({type(error).__name__}: {error}); see the diagnostic log."))

    def _render_status(self) -> None:
        snap = self.snapshot
        text = Text()
        if not snap.complete:
            text.append_text(fmt.unavailable("; ".join(snap.errors)))
            text.append("\n")
        human = sum(1 for u in snap.users if snap.is_human(u))
        text.append(f"{len(snap.users)} users ({human} human) · {len(snap.groups)} groups · "
                    f"updated {fmt.local_time_now()}", "dim")
        if not self.ctx.sudo_available:
            text.append(" · creating a user needs sudo (press 'a')", "dim")
        if self._passwords.error:
            style = "dim" if not self._privileged_sudo else "yellow"
            text.append("\n").append_text(fmt.plain(self._passwords.error, style))
        for note in snap.notes:
            text.append("\n").append_text(fmt.plain(note, "dim"))
        self.query_one("#acct-status", Static).update(text)

    def _password_cell(self, user: LocalUser) -> Text:
        if self._passwords.error:
            return Text(NEEDS_SUDO if not self._privileged_sudo else "unavailable",
                        "dim" if not self._privileged_sudo else "yellow")
        status = self._passwords.values.get(user.name)
        if status is None:
            return Text("not listed", "yellow")
        label, style = PASSWORD_LABELS[status.state]
        return Text(label, style)

    def _expiry_cell(self, user: LocalUser) -> Text:
        if self._passwords.error:
            return Text(NEEDS_SUDO if not self._privileged_sudo else "unavailable",
                        "dim" if not self._privileged_sudo else "yellow")
        if not self.snapshot.is_human(user):
            return Text("not read", "dim")
        read = self._expiry.get(user.name)
        if read is None or read.error:
            return Text("unavailable", "yellow")
        expires = read.values["expires"]
        if expires is None:
            return Text("never")
        return Text(f"expired {expires:%Y-%m-%d}" if read.values["expired"] else f"{expires:%Y-%m-%d}",
                    "red" if read.values["expired"] else "")

    def _render_users(self) -> None:
        snap = self.snapshot
        table = self.query_one("#users-table", DataTable)
        selected = _selected_key(table)
        table.clear()
        for user in filter_users(snap, self.query_one("#user-filter", Input).value):
            primary = snap.primary_group(user)
            human = snap.is_human(user)
            table.add_row(
                fmt.clip(user.name, NAME_WIDTH, "bold" if human else ""),
                fmt.plain(user.uid),
                Text("human") if human else Text("system", "dim"),
                self._password_cell(user), self._expiry_cell(user),
                fmt.clip(primary.name if primary else f"{user.gid} (missing)", NAME_WIDTH,
                         "" if primary else "yellow"),
                fmt.clip(", ".join(snap.supplementary_groups(user.name)) or "—", GROUPS_WIDTH),
                fmt.clip(user.home, HOME_WIDTH), fmt.clip(user.shell, SHELL_WIDTH),
                key=user.name,
            )
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), scroll=False)

    def _render_groups(self) -> None:
        snap = self.snapshot
        table = self.query_one("#groups-table", DataTable)
        selected = _selected_key(table)
        table.clear()
        query = self.query_one("#group-filter", Input).value.strip().lower()
        for group in sorted(snap.groups, key=lambda g: (g.gid, g.name)):
            members = snap.members_of(group.name)
            if query and not (query in group.name.lower() or query == str(group.gid)
                              or any(query in m.lower() for m in members)):
                continue
            table.add_row(fmt.clip(group.name, NAME_WIDTH), fmt.plain(group.gid),
                          fmt.clip(", ".join(members) or "—", MEMBERS_WIDTH),
                          group_note(snap, group.name, group.gid), key=group.name)
        if selected is not None and selected in table.rows:
            table.move_cursor(row=table.get_row_index(selected), scroll=False)

    # ---- events and actions

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        self.tab = (event.pane.id or "tab-users").removeprefix("tab-")
        self.refresh_bindings()

    def on_input_changed(self, event: Input.Changed) -> None:
        if self.snapshot is None:
            return
        if event.input.id == "user-filter":
            self._render_users()
        elif event.input.id == "group-filter":
            self._render_groups()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id in ("user-filter", "group-filter"):
            self.query_one(self.TABLES[self.tab], DataTable).focus()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "users-table" and self.snapshot is not None:
            user = self.snapshot.user(str(event.row_key.value))
            if user is not None:
                self.app.push_screen(self._details_screen(user))

    def _details_screen(self, user: LocalUser) -> UserDetailsScreen:
        """The details modal. With sudo, the effective sudo rules are read in a thread once it is open."""
        accounts, name = self.ctx.accounts, user.name
        render = lambda rules: self._details(user, rules)          # noqa: E731
        if not self.ctx.sudo_available:
            return UserDetailsScreen(render, accounts.sudo_rules(name, False))
        return UserDetailsScreen(render, None, load=lambda: accounts.sudo_rules(name, True))

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in USER_ACTIONS:
            return self.tab == "users"
        if action == "leave_filter":
            return self.app.focused is self.query_one(self.FILTERS[self.tab], Input)
        return True

    def _show_tab(self, key: str) -> None:
        self.tab = key          # at once: a key pressed before TabActivated arrives must use the new tab
        focus_was_in_pane = self.app.focused is not None and self.app.focused in self.query("TabPane *")
        self.query_one("#acct-tabs", TabbedContent).active = f"tab-{key}"
        if focus_was_in_pane:
            # The focused table is now hidden; Textual would refocus a widget in the hidden pane, which
            # makes TabbedContent switch straight back. Keep focus on the matching table instead.
            self.query_one(self.TABLES[key], DataTable).focus()
        self.refresh_bindings()

    def action_next_tab(self) -> None:
        self._show_tab(TABS[(TABS.index(self.tab) + 1) % len(TABS)])

    def action_previous_tab(self) -> None:
        self._show_tab(TABS[(TABS.index(self.tab) - 1) % len(TABS)])

    def action_filter(self) -> None:
        self.query_one(self.FILTERS[self.tab], Input).focus()

    def action_leave_filter(self) -> None:
        self.query_one(self.TABLES[self.tab], DataTable).focus()

    def action_reload(self) -> None:
        self.invalidate_privileged()
        self.refresh_now()

    # ---- shared plumbing for account changes

    def _ready_for_change(self, sudo_message: str) -> bool:
        if self._account_busy:
            self.app.notify("An account change is already in progress.", severity="warning")
            return False
        if not self.ctx.sudo_available:
            self.app.notify(sudo_message, title="sudo needed", severity="warning")
            return False
        return self.snapshot is not None

    def _selected_user(self) -> str | None:
        name = _selected_key(self.query_one("#users-table", DataTable))
        if name is None:
            self.app.notify("Select a user in the list first.", severity="warning")
        return name

    def _in_worker(self, work, then) -> None:
        """Run ``work`` in a thread; call ``then(result)`` on the UI thread when it finishes."""
        self._account_busy = True
        worker = self.run_worker(work, name=ACCOUNT_GROUP, group=ACCOUNT_GROUP, thread=True, exit_on_error=False)
        self._continuations[worker] = then

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        # Refresh workers: Textual itself also calls LiveRefresh.on_worker_state_changed (it runs
        # the handler of every class in the MRO), so calling it here applied each refresh twice.
        if event.worker.group != ACCOUNT_GROUP:
            return
        if event.state is WorkerState.SUCCESS:
            self._continuations.pop(event.worker)(event.worker.result)
        elif event.state in (WorkerState.ERROR, WorkerState.CANCELLED):
            self._continuations.pop(event.worker, None)
            self._account_busy = False
            self.app.notify(f"The account change stopped unexpectedly: {event.worker.error}. Check the audit log "
                            "and the Users list before trying again.", severity="error", markup=False)

    def _command(self, plan: AccountPlan) -> list[str]:
        if plan.run_as is not None:
            return plan.audit_command                  # the key helper, run as the user (source abbreviated)
        return list(plan.argv) if self.ctx.runner.is_root else ["sudo", "-n", "--", *plan.argv]

    def _refused(self, outcome: PlanOutcome) -> None:
        self._account_busy = False
        self.app.notify("; ".join(outcome.decision.reasons), title="Not allowed", severity="error", markup=False)

    def _confirm(self, plan: AccountPlan, dialog: ModalScreen) -> None:
        self.app.push_screen(dialog, lambda ok: self._on_confirm(plan, ok))

    def _on_confirm(self, plan: AccountPlan, confirmed: bool | None) -> None:
        if not confirmed:
            self._record_cancelled(plan)
            return
        if plan.action == "password_set":
            self._run_password(plan)
            return
        admin = self.ctx.account_admin
        then = (lambda result: self._created(plan, result)) if plan.action == "create" else self._change_done
        self._in_worker(lambda: admin.execute(plan), then)

    def _record_cancelled(self, plan: AccountPlan) -> None:
        self._account_busy = False
        try:
            self.ctx.account_admin.record_cancelled(plan)
            self.app.notify(f"{plan.audit_action} {plan.username} cancelled; nothing was run.")
        except DatabaseError as exc:
            self.app.notify(f"Cancelled; nothing was run. The cancellation could not be audited: {exc}",
                            severity="error", markup=False)

    def _change_done(self, result: ActionResult) -> None:
        self._account_busy = False
        if result.ok and "verification found" in result.message:
            self.app.notify(result.message, title="Done, with warnings", severity="warning", markup=False)
        else:
            notify_result(self.app, result)
        self.invalidate_privileged()
        self.refresh_now()

    # ---- create a user (Stage 4.3)

    def action_create_user(self) -> None:
        if self.tab == "groups":
            self._create_group()
            return
        if not self._ready_for_change(SUDO_REQUIRED):
            return
        if not self.snapshot.shells:
            self.app.notify("No login shells could be read from /etc/shells; a user cannot be created.",
                            severity="error")
            return
        self._open_create_form()

    def _open_create_form(self, initial: CreateRequest | None = None, error: str = "") -> None:
        self.app.push_screen(CreateUserDialog(self.snapshot.shells, self.snapshot.home_base, initial, error),
                             self._on_create_form)

    def _on_create_form(self, request: CreateRequest | None) -> None:
        if request is None:                 # form closed: nothing was planned, so nothing to audit
            return
        admin = self.ctx.account_admin
        self._in_worker(lambda: admin.plan_create(request.username, request.login_shell, request.comment),
                        lambda outcome: self._plan_ready(request, outcome))

    def _plan_ready(self, request: CreateRequest, outcome: PlanOutcome) -> None:
        if outcome.plan is None:
            self._account_busy = False
            self._open_create_form(request, "; ".join(outcome.decision.reasons))
            return
        self._confirm(outcome.plan, self._create_confirmation(outcome.plan))

    def _create_confirmation(self, plan: AccountPlan) -> ConfirmDialog:
        home = f"{self.snapshot.home_base}/{plan.username}"
        lines = [f"Create the local user '{plan.username}'?",
                 f"Home directory: {home} (created and filled from /etc/skel)",
                 f"Primary group: {plan.username} (a new group with the same name)",
                 f"Login shell: {plan.login_shell}",
                 f"Comment: {plan.comment or '(none)'}", "", *plan.warnings]
        return ConfirmDialog("Create user", "\n".join(lines), command=self._command(plan), confirm_label="Confirm")

    def _created(self, plan: AccountPlan, result: ActionResult) -> None:
        self._change_done(result)
        if not result.ok:
            return
        dialog = ConfirmDialog("Set a password?", "\n".join([
            f"'{plan.username}' was created without a password, so it cannot log in with one yet.",
            "Set a password now?", "", REAUTH_NOTE]), confirm_label="Set password")
        self.app.push_screen(dialog, lambda ok: self._start_password(plan.username) if ok else None)

    # ---- set a password (Stage 8.2): sudo asks for the administrator's own password first

    def action_set_password(self) -> None:
        if not self._ready_for_change(SUDO_NEEDED) or (name := self._selected_user()) is None:
            return
        self._start_password(name)

    def _start_password(self, name: str) -> None:
        if not self._ready_for_change(SUDO_NEEDED):
            return
        admin = self.ctx.account_admin
        self._in_worker(lambda: admin.plan_password(name), self._password_plan_ready)

    def _password_plan_ready(self, outcome: PlanOutcome) -> None:
        if outcome.plan is None:
            self._refused(outcome)
            return
        plan = outcome.plan
        dialog = ConfirmDialog("Set password", "\n".join([f"Set a new password for '{plan.username}'?", "",
                                                         *plan.warnings]),
                               command=plan.audit_command, confirm_label="Continue")
        self._confirm(plan, dialog)

    def _run_password(self, plan: AccountPlan) -> None:
        """On the UI thread: the TUI is suspended so sudo and passwd can use the real terminal."""
        admin = self.ctx.account_admin
        try:
            with self.app.suspend():
                print(f"PyOctopus: setting the password of '{plan.username}'.")
                print("First, sudo asks for YOUR password (to confirm it is you).")
                print(f"Then passwd asks for the new password of '{plan.username}' twice. "
                      "PyOctopus never sees either password.")
                result = admin.execute(plan)
        except SuspendNotSupported:
            self._account_busy = False
            self.app.notify(f"Cannot suspend the interface here; nothing was run. Set the password in a terminal "
                            f"with 'sudo passwd -- {plan.username}'.", severity="error", markup=False)
            return
        self._change_done(result)

    # ---- groups (Stage 8.2): create and delete, on the Groups tab

    def _create_group(self) -> None:
        if not self._ready_for_change(GROUP_SUDO_NEEDED):
            return
        dialog = InputDialog("New group", "Group name (lowercase letters, digits, '-' and '_'; at most 32):",
                             placeholder="e.g. developers", validator=validate_group_name)
        self.app.push_screen(dialog, self._group_name_entered)

    def _group_name_entered(self, name: str | None) -> None:
        if not name:                        # closed: nothing planned, nothing to audit
            return
        admin = self.ctx.group_admin
        self._in_worker(lambda: admin.plan_create(name), self._group_plan_ready)

    def _delete_group(self) -> None:
        if not self._ready_for_change(GROUP_SUDO_NEEDED):
            return
        name = _selected_key(self.query_one("#groups-table", DataTable))
        if name is None:
            self.app.notify("Select a group in the list first.", severity="warning")
            return
        admin = self.ctx.group_admin
        self._in_worker(lambda: admin.plan_delete(name), self._group_plan_ready)

    def _group_plan_ready(self, outcome: GroupPlanOutcome) -> None:
        if outcome.plan is None:
            self._refused(outcome)
            return
        plan = outcome.plan
        command = list(plan.argv) if self.ctx.runner.is_root else plan.audit_command
        if plan.typed_confirmation:
            dialog = DeleteGroupDialog(plan, command)
        else:
            dialog = ConfirmDialog("Create group", "\n".join([f"Create the group '{plan.name}'?", "",
                                                             *plan.warnings]),
                                   command=command, confirm_label="Confirm")
        self.app.push_screen(dialog, lambda ok: self._group_confirmed(plan, ok))

    def _group_confirmed(self, plan: GroupPlan, confirmed: bool | None) -> None:
        admin = self.ctx.group_admin
        if not confirmed:
            self._account_busy = False
            try:
                admin.record_cancelled(plan)
                self.app.notify(f"{plan.audit_action} {plan.name} cancelled; nothing was run.")
            except DatabaseError as exc:
                self.app.notify(f"Cancelled; nothing was run. The cancellation could not be audited: {exc}",
                                severity="error", markup=False)
            return
        self._in_worker(lambda: admin.execute(plan), self._change_done)

    # ---- lock / unlock / disable / enable (Stage 4.4)

    def action_account_state(self) -> None:
        if not self._ready_for_change(SUDO_NEEDED) or (name := self._selected_user()) is None:
            return
        admin = self.ctx.account_admin
        self._in_worker(lambda: admin.account_state(name), lambda state: self._state_read(name, state))

    def _state_read(self, name: str, state: AccountState) -> None:
        self._account_busy = False
        if state.error:
            self.app.notify(f"The state of '{name}' could not be read: {state.error}", severity="error",
                            markup=False)
            return
        self.app.push_screen(AccountStateDialog(name, state), lambda action: self._state_chosen(name, action))

    def _state_chosen(self, name: str, action: str | None) -> None:
        if action is None:                  # chooser closed: nothing planned, nothing to audit
            return
        admin = self.ctx.account_admin
        self._in_worker(lambda: admin.plan_state_change(name, action), self._state_plan_ready)

    def _state_plan_ready(self, outcome: PlanOutcome) -> None:
        if outcome.plan is None:
            self._refused(outcome)
            return
        plan = outcome.plan
        summary = {
            "lock": f"Lock the password of '{plan.username}'?",
            "unlock": f"Unlock the password of '{plan.username}'?",
            "disable": f"Disable the account '{plan.username}' (expire it: no logins at all)?",
            "enable": f"Enable the account '{plan.username}' (clear its expiry date)?",
        }[plan.action]
        dialog = ConfirmDialog(STATE_LABELS[plan.action], "\n".join([summary, "", *plan.warnings]),
                               command=self._command(plan), confirm_label="Confirm",
                               danger=plan.action in ("lock", "disable"))
        self._confirm(plan, dialog)

    # ---- delete (Stage 4.4)

    def action_delete_user(self) -> None:
        if self.tab == "groups":
            self._delete_group()
            return
        if not self._ready_for_change(SUDO_NEEDED) or (name := self._selected_user()) is None:
            return
        admin = self.ctx.account_admin
        self._in_worker(lambda: (admin.plan_delete(name), admin.home_removal_allowed(name)),
                        lambda result: self._delete_plan_ready(*result))

    def _delete_plan_ready(self, outcome: PlanOutcome, removal_block: str | None) -> None:
        if outcome.plan is None:
            self._refused(outcome)
            return
        plan = outcome.plan
        user = self.snapshot.user(plan.username)
        dialog = DeleteUserDialog(plan, user.home if user else "?", user.uid if user else -1, removal_block,
                                  sudo_prefix=not self.ctx.runner.is_root)
        self.app.push_screen(dialog, lambda choice: self._delete_chosen(plan, choice))

    def _delete_chosen(self, plan: AccountPlan, choice: DeleteChoice | None) -> None:
        final = replace(plan, remove_home=bool(choice and choice.remove_home))
        self._on_confirm(final, bool(choice and choice.confirmed))

    # ---- group membership and sudo (Stage 4.5)

    def action_group_membership(self) -> None:
        if not self._ready_for_change(SUDO_NEEDED) or (name := self._selected_user()) is None:
            return
        user = self.snapshot.user(name)
        primary = self.snapshot.primary_group(user) if user else None
        addable, removable = group_choices(self.snapshot, name)
        dialog = GroupMembershipDialog(name, primary.name if primary else "?",
                                       self.snapshot.supplementary_groups(name), addable, removable)
        self.app.push_screen(dialog, lambda choice: self._group_chosen(name, choice))

    def _group_chosen(self, name: str, choice: GroupChoice | None) -> None:
        if choice is None:                  # dialog closed: nothing planned, nothing to audit
            return
        admin = self.ctx.account_admin
        self._in_worker(lambda: admin.plan_group_change(name, choice.action, choice.group), self._membership_plan_ready)

    def action_sudo_access(self) -> None:
        if not self._ready_for_change(SUDO_NEEDED) or (name := self._selected_user()) is None:
            return
        sudo = self.snapshot.group(SUDO_GROUP)
        member = SUDO_GROUP in self.snapshot.groups_of(name) if sudo else False
        action = "sudo_revoke" if member else "sudo_grant"
        admin = self.ctx.account_admin
        self._in_worker(lambda: admin.plan_sudo_change(name, action), self._membership_plan_ready)

    def _membership_plan_ready(self, outcome: PlanOutcome) -> None:
        if outcome.plan is None:
            self._refused(outcome)
            return
        plan = outcome.plan
        current = ", ".join(self.snapshot.supplementary_groups(plan.username)) or "none"
        group = plan.activity_group
        title, question = {
            "group_add": ("Add to group", f"Add '{plan.username}' to the group '{group}'?"),
            "group_remove": ("Remove from group", f"Remove '{plan.username}' from the group '{group}'?"),
            "sudo_grant": ("Grant sudo access", f"'{plan.username}' is not a member of 'sudo'. Add them to it?"),
            "sudo_revoke": ("Revoke sudo access", f"'{plan.username}' is a member of 'sudo'. Remove them from it?"),
        }[plan.action]
        lines = [question, f"Current supplementary groups: {current}", "", *plan.warnings]
        danger = plan.action.startswith("sudo") or group in PRIVILEGED_GROUPS
        self._confirm(plan, ConfirmDialog(title, "\n".join(lines), command=self._command(plan),
                                          confirm_label="Confirm", danger=danger))

    # ---- SSH public keys (Stage 4.6)

    def action_ssh_keys(self) -> None:
        if not self._ready_for_change(SUDO_NEEDED) or (name := self._selected_user()) is None:
            return
        admin = self.ctx.account_admin
        self._in_worker(lambda: admin.list_keys(name), lambda listing: self._keys_listed(name, listing))

    def _keys_listed(self, name: str, listing: KeyListing) -> None:
        self._account_busy = False
        if listing.error:
            self.app.notify(f"The SSH keys of '{name}' could not be read: {listing.error}", severity="error",
                            markup=False)
            return
        self.app.push_screen(SSHKeysDialog(name, listing), lambda choice: self._key_chosen(name, listing, choice))

    def _key_chosen(self, name: str, listing: KeyListing, choice: KeyChoice | None) -> None:
        if choice is None:                  # dialog closed: nothing planned, nothing to audit
            return
        if choice.action == "add":
            self._open_add_key(name, listing.path)
            return
        admin = self.ctx.account_admin
        self._in_worker(lambda: admin.plan_key_remove(name, choice.fingerprint), self._key_plan_ready)

    def _open_add_key(self, name: str, path: str, text: str = "", error: str = "") -> None:
        self.app.push_screen(AddSSHKeyDialog(name, path, text, error), lambda key: self._key_entered(name, path, key))

    def _key_entered(self, name: str, path: str, text: str | None) -> None:
        if text is None:
            return
        admin = self.ctx.account_admin

        def ready(outcome: PlanOutcome) -> None:
            if outcome.plan is None:
                self._account_busy = False
                self._open_add_key(name, path, text, "; ".join(outcome.decision.reasons))
            else:
                self._key_plan_ready(outcome)
        self._in_worker(lambda: admin.plan_key_add(name, text), ready)

    def _key_plan_ready(self, outcome: PlanOutcome) -> None:
        if outcome.plan is None:
            self._refused(outcome)
            return
        plan = outcome.plan
        if plan.action == "ssh_key_add":
            key = parse_public_key(plan.key_line)
            title = "Add SSH key"
            lines = [f"Authorize this key for '{plan.username}'?", f"Type: {key.type}",
                     f"Fingerprint: {key.fingerprint}", f"Comment: {key.comment or '(none)'}"]
        else:
            title = "Remove SSH key"
            lines = [f"Remove this key from '{plan.username}'?", f"Fingerprint: {plan.fingerprint}"]
        self._confirm(plan, ConfirmDialog(title, "\n".join([*lines, "", *plan.warnings]), command=self._command(plan),
                                          confirm_label="Confirm", danger=plan.action == "ssh_key_remove"))

    # ---- details

    def _details(self, user: LocalUser, sudo_rules: PrivilegedRead | None = None) -> Text:
        """``sudo_rules``: the result of AccountReader.sudo_rules, or None while it is being read."""
        snap = self.snapshot
        human = snap.is_human(user)
        primary = snap.primary_group(user)
        supplementary = snap.supplementary_groups(user.name)
        text = Text()

        def line(label: str, value: Text | str) -> None:
            text.append(f"{label}: ", "bold")
            text.append_text(value if isinstance(value, Text) else fmt.plain(value))
            text.append("\n")

        line("User", user.name)
        line("UID / GID", f"{user.uid} / {user.gid}")
        line("Comment", user.comment or "—")
        line("Home", user.home)
        shell_note = ""
        if user.shell not in snap.shells and user.shell not in NOLOGIN_SHELLS:
            shell_note = " (not listed in /etc/shells)"
        line("Login shell", user.shell + shell_note)
        low, high = snap.uid_range.minimum, snap.uid_range.maximum
        line("Type", f"human account (UID {low}-{high})" if human else
             f"system account (outside UID {low}-{high})")
        line("Primary group", primary.name if primary else Text(f"GID {user.gid} has no group entry", "yellow"))
        line("Supplementary groups", ", ".join(supplementary) or "—")
        password, expiry = self._password_cell(user), self._expiry_cell(user)
        line("Password", password)
        line("Account expiry", expiry)
        line("Account state", self._account_state(user, password.plain, expiry.plain))
        if user.name == self.ctx.privileges.user:
            text.append_text(Text("This is the account running PyOctopus.\n", "dim"))
        if self._passwords.error:
            text.append_text(fmt.plain(self._passwords.error, "dim").append("\n"))
        text.append("\nEffective permissions\n", "bold underline")
        line("Sudo rules", _sudo_rules_text(sudo_rules))
        line("Group capabilities", _capabilities_text(snap.groups_of(user.name)))
        line("Can authenticate", self._authentication_note(user, password.plain, expiry.plain))
        return text

    def _authentication_note(self, user: LocalUser, password: str, expiry: str) -> Text:
        """Whether a locked password or an expired account currently stops this account authenticating."""
        if password == NEEDS_SUDO:
            return Text("unknown: the password and expiry state need sudo (press 'a')", "dim")
        if expiry.startswith("expired"):
            note = Text("no: the account has expired, so every login is refused (password, SSH keys), and su "
                        "and sudo fail", "red")
        elif password in ("unavailable", "unrecognised", "not listed") or expiry in ("unavailable", "not read"):
            return Text("unknown: the password or expiry state could not be read", "yellow")
        elif password == "locked":
            note = Text("not with a password: it is locked, so password logins, su to it and its sudo fail; "
                        "SSH key logins still work", "yellow")
        elif password == "no password":
            note = Text("no password is set: password logins and its sudo fail (or, with PAM's nullok, may "
                        "need none at all); set one with 'p'", "red")
        else:
            note = Text("yes: its password works for logins, su and sudo", "green")
        if user.shell in NOLOGIN_SHELLS:
            note.append(f"; its login shell is {user.shell}, so interactive logins end at once", "dim")
        return note

    def _account_state(self, user: LocalUser, password: str, expiry: str) -> Text:
        if password in (NEEDS_SUDO, "unavailable") or expiry in (NEEDS_SUDO, "unavailable", "not read"):
            return Text("unknown (password or expiry state unavailable)", "yellow")
        if password == "locked" and expiry.startswith("expired"):
            return Text("disabled: password locked and account expired (all logins blocked)", "red")
        if expiry.startswith("expired"):
            return Text("expired: all logins blocked", "red")
        if password == "locked":
            return Text("password locked: password logins blocked; SSH key logins may still work", "yellow")
        if password == "no password":
            return Text("no password set", "yellow")
        return Text("active")


class AccountStateDialog(ModalScreen[str | None]):
    """Choose lock / unlock / disable / enable. Only changes that would do something can be chosen."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, name: str, state: AccountState) -> None:
        super().__init__()
        self._name = name
        self._state = state

    def compose(self) -> ComposeResult:
        state = self._state
        expiry = "never" if state.expires is None else f"{state.expires:%Y-%m-%d}"
        if state.expired:
            expiry += " (expired: account disabled)"
        with Vertical(classes="dialog"):
            yield Label(fmt.sanitize(f"Account state: {self._name}"), classes="dialog-title", markup=False)
            yield Static(f"Password: {PASSWORD_WORDS.get(state.password or '?', 'unknown')}\n"
                         f"Account expiry: {expiry}", markup=False)
            options = []
            for action in STATE_ACTIONS:
                problem = state_action_problem(action, state)
                label = STATE_LABELS[action] + (f" — {problem}" if problem else "")
                options.append(Option(label, id=action, disabled=problem is not None))
            yield OptionList(*options, id="state-options")
            yield Static("Lock/unlock affect password logins only (SSH keys still work). Disable/enable use the "
                         "account expiry date, which blocks every login.", classes="dialog-command", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        options = self.query_one("#state-options", OptionList)
        options.focus()
        enabled = [i for i, action in enumerate(STATE_ACTIONS) if not options.get_option(action).disabled]
        options.highlighted = enabled[0] if enabled else None

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(event.option.id)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


@dataclass(frozen=True)
class GroupChoice:
    action: str          # "group_add" or "group_remove"
    group: str


class GroupMembershipDialog(ModalScreen[GroupChoice | None]):
    """Choose one supplementary group to add or remove. Blocked and administrative groups are not offered."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, name: str, primary: str, current: tuple[str, ...], addable: tuple[str, ...],
                 removable: tuple[str, ...]) -> None:
        super().__init__()
        self._name, self._primary, self._current = name, primary, current
        self._addable, self._removable = addable, removable

    @staticmethod
    def _label(group: str) -> str:
        reason = PRIVILEGED_GROUPS.get(group)
        if reason is None:
            return group
        return f"{group} (root-equivalent)" if "equivalent to root" in reason else f"{group} (privileged)"

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog group-dialog"):
            yield Label(fmt.sanitize(f"Groups: {self._name}"), classes="dialog-title", markup=False)
            yield Static(fmt.sanitize(f"Primary group: {self._primary} (cannot be removed here)\n"
                                      f"Supplementary: {', '.join(self._current) or 'none'}", keep_newlines=True),
                         markup=False)
            yield Label("Add to a group:", markup=False)
            with Horizontal(classes="group-row"):
                yield Select([(self._label(g), g) for g in self._addable], prompt="choose a group", compact=True,
                             id="add-group", disabled=not self._addable)
                yield Button("Add", id="add", compact=True, disabled=not self._addable)
            yield Label("Remove from a group:", markup=False)
            with Horizontal(classes="group-row"):
                yield Select([(g, g) for g in self._removable], prompt="choose a group", compact=True,
                             id="remove-group", disabled=not self._removable)
                yield Button("Remove", id="remove", compact=True, disabled=not self._removable)
            yield Static("", id="group-error", classes="dialog-error", markup=False)
            yield Static("root, shadow, disk and kmem are never assigned. Sudo access: press 's' in the list.",
                         classes="dialog-command", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        target = "#add-group" if self._addable else "#remove-group" if self._removable else "#cancel"
        self.query_one(target).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        action, select = ("group_add", "#add-group") if event.button.id == "add" else ("group_remove", "#remove-group")
        value = self.query_one(select, Select).value
        if not isinstance(value, str):          # nothing chosen (the blank prompt entry)
            self.query_one("#group-error", Static).update("Choose a group from the list first.")
            return
        self.dismiss(GroupChoice(action, value))

    def action_cancel(self) -> None:
        self.dismiss(None)


@dataclass(frozen=True)
class KeyChoice:
    action: str                     # "add" or "remove"
    fingerprint: str | None = None


class SSHKeysDialog(ModalScreen[KeyChoice | None]):
    """The user's authorized keys; 'a' adds one, 'd' removes the highlighted one (both confirmed next)."""

    BINDINGS = [Binding("escape", "close", "Close"), Binding("a", "add", "Add"), Binding("d", "remove", "Remove")]

    def __init__(self, name: str, listing: KeyListing) -> None:
        super().__init__()
        self._name = name
        self._listing = listing

    def compose(self) -> ComposeResult:
        listing = self._listing
        count = f"{len(listing.keys)} key(s)" if listing.file_exists else "no authorized_keys file yet"
        with Vertical(classes="dialog"):
            yield Label(fmt.sanitize(f"SSH keys: {self._name}"), classes="dialog-title", markup=False)
            yield Static(fmt.sanitize(f"{listing.path} · {count}"), markup=False)
            options = []
            for index, key in enumerate(listing.keys):
                label = f"{key.type:<20} {key.short_fingerprint}  {key.comment or '-'}"
                if key.options:
                    label += "  (options)"
                options.append(Option(fmt.sanitize(label), id=f"key-{index}"))
            yield OptionList(*options, id="key-list")
            if listing.notes:
                with VerticalScroll(classes="dialog-body"):
                    yield Static(fmt.sanitize("\n".join(listing.notes), keep_newlines=True), id="key-notes",
                                 markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Add (a)", id="add", variant="primary")
                yield Button("Remove (d)", id="remove", variant="error", disabled=not listing.keys)
                yield Button("Close", id="close")

    def on_mount(self) -> None:
        self.query_one("#key-list" if self._listing.keys else "#add").focus()

    def action_add(self) -> None:
        self.dismiss(KeyChoice("add"))

    def action_remove(self) -> None:
        index = self.query_one("#key-list", OptionList).highlighted
        if index is None or not self._listing.keys:
            return
        self.dismiss(KeyChoice("remove", self._listing.keys[index].fingerprint))

    def action_close(self) -> None:
        self.dismiss(None)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()                        # Enter on a key does nothing by itself: use 'd' to remove it

    def on_button_pressed(self, event: Button.Pressed) -> None:
        {"add": self.action_add, "remove": self.action_remove, "close": self.action_close}[event.button.id]()


class AddSSHKeyDialog(ModalScreen[str | None]):
    """Paste one public key. It is validated here, again when planned, and again by the helper."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, name: str, path: str, text: str = "", error: str = "") -> None:
        super().__init__()
        self._name, self._path, self._text, self._error = name, path, text, error

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(fmt.sanitize(f"Add an SSH key for {self._name}"), classes="dialog-title", markup=False)
            yield Label("Paste ONE public key (the contents of a .pub file):", markup=False)
            yield Input(self._text, id="new-key", compact=True, max_length=16384, placeholder="ssh-ed25519 AAAA…")
            yield Static(fmt.sanitize(f"Into: {self._path}\nOwner: {self._name} (written by the account itself; "
                                      "~/.ssh 0700, authorized_keys 0600)", keep_newlines=True), markup=False)
            yield Static(self._error, id="key-error", classes="dialog-error", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Next", id="next", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#new-key", Input).focus()

    def _submit(self) -> None:
        text = self.query_one("#new-key", Input).value
        try:
            parse_public_key(text)
        except ValidationError as exc:
            self.query_one("#key-error", Static).update(str(exc))
            return
        self.dismiss(text)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "next":
            self._submit()
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


@dataclass(frozen=True)
class DeleteChoice:
    confirmed: bool
    remove_home: bool


class DeleteGroupDialog(ModalScreen[bool]):
    """Typed confirmation for deleting a group: Delete stays disabled until the name is typed exactly."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, plan: GroupPlan, command: list[str]) -> None:
        super().__init__()
        self._plan = plan
        self._command = command

    def compose(self) -> ComposeResult:
        name = self._plan.name
        with Vertical(classes="dialog dialog-danger"):
            yield Label(fmt.sanitize(f"Delete group '{name}' (GID {self._plan.gid})"), classes="dialog-title",
                        markup=False)
            with VerticalScroll(classes="dialog-body"):
                yield Static("\n".join(self._plan.warnings), markup=False)
            yield Label(f"Type the group name '{name}' to confirm:", markup=False)
            yield Input(id="confirm-group", compact=True, max_length=32)
            yield Static("Command: " + fmt.sanitize(shlex.join(self._command)), classes="dialog-command",
                         markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Confirm Delete", id="confirm", variant="error", disabled=True)
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#confirm-group", Input).focus()

    def _valid(self) -> bool:
        return self.query_one("#confirm-group", Input).value == self._plan.name

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query_one("#confirm", Button).disabled = not self._valid()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if self._valid():
            self.dismiss(True)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "confirm" and self._valid():
            self.dismiss(True)
        elif event.button.id == "cancel":
            self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)


class DeleteUserDialog(ModalScreen[DeleteChoice]):
    """Typed confirmation for deletion. Confirm Delete stays disabled until the account name is typed
    exactly; removing the home directory is an opt-in that also needs the home path typed."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, plan: AccountPlan, home: str, uid: int, removal_block: str | None, *,
                 sudo_prefix: bool = True) -> None:
        super().__init__()
        self._plan = plan
        self._home = home
        self._uid = uid
        self._removal_block = removal_block
        self._sudo_prefix = sudo_prefix

    def compose(self) -> ComposeResult:
        name = self._plan.username
        policy_warnings = [w for w in self._plan.warnings if w not in deletion_notes(self._home, self._uid, False)]
        with Vertical(classes="dialog dialog-danger"):
            yield Label(fmt.sanitize(f"Delete user '{name}'"), classes="dialog-title", markup=False)
            with VerticalScroll(classes="dialog-body"):
                yield Static("", id="delete-notes", markup=False)
                if policy_warnings:
                    yield Static("\n".join(policy_warnings), markup=False)
            yield Checkbox("Also remove the home and mail spool (permanent)", id="remove-home",
                           disabled=self._removal_block is not None)
            if self._removal_block:
                yield Static(self._removal_block, classes="dialog-error", markup=False)
            yield Label(f"Type the username '{name}' to confirm:", markup=False)
            yield Input(id="confirm-name", compact=True, max_length=32)
            yield Label(f"Type the home directory {self._home} to confirm its removal:", id="confirm-home-label",
                        markup=False)
            yield Input(id="confirm-home", compact=True)
            yield Static("", id="delete-command", classes="dialog-command", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Confirm Delete", id="confirm", variant="error", disabled=True)
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#confirm-name", Input).focus()
        self._update()

    @property
    def remove_home(self) -> bool:
        return self._removal_block is None and self.query_one("#remove-home", Checkbox).value

    def _valid(self) -> bool:
        if self.query_one("#confirm-name", Input).value != self._plan.username:
            return False
        return not self.remove_home or self.query_one("#confirm-home", Input).value == self._home

    def _update(self) -> None:
        remove = self.remove_home
        self.query_one("#confirm-home-label").display = remove
        self.query_one("#confirm-home").display = remove
        self.query_one("#delete-notes", Static).update(
            fmt.sanitize("\n".join(deletion_notes(self._home, self._uid, remove)), keep_newlines=True))
        argv = list(replace(self._plan, remove_home=remove).argv)
        command = ["sudo", "-n", "--", *argv] if self._sudo_prefix else argv
        self.query_one("#delete-command", Static).update("Command: " + fmt.sanitize(shlex.join(command)))
        self.query_one("#confirm", Button).disabled = not self._valid()

    def on_input_changed(self, event: Input.Changed) -> None:
        self._update()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        self._update()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if self._valid():
            self.dismiss(DeleteChoice(True, self.remove_home))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "confirm" and self._valid():
            self.dismiss(DeleteChoice(True, self.remove_home))
        elif event.button.id == "cancel":
            self.action_cancel()

    def action_cancel(self) -> None:
        self.dismiss(DeleteChoice(False, self.remove_home))


class CreateUserDialog(ModalScreen[CreateRequest | None]):
    """The creation form. Every field is validated here and again by AccountAdmin before anything runs."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, shells: tuple[str, ...], home_base: str, initial: CreateRequest | None = None,
                 error: str = "") -> None:
        super().__init__()
        self._shells = shells
        self._home_base = home_base
        self._initial = initial or CreateRequest("", "/bin/bash" if "/bin/bash" in shells else shells[0])
        self._error = error

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog create-dialog"):
            yield Label("Create a local user", classes="dialog-title", markup=False)
            yield Label("Username (lowercase; letters, digits, _ or -)", markup=False)
            yield Input(self._initial.username, id="new-username", compact=True, max_length=MAX_ACCOUNT_NAME,
                        placeholder="e.g. alice")
            yield Label("Login shell (from /etc/shells)", markup=False)
            shell = self._initial.login_shell if self._initial.login_shell in self._shells else self._shells[0]
            yield Select([(s, s) for s in self._shells], value=shell, allow_blank=False, id="new-shell",
                         compact=True)
            yield Label("Full name / comment (optional)", markup=False)
            yield Input(self._initial.comment, id="new-comment", compact=True, max_length=MAX_GECOS_LENGTH)
            yield Static("", id="new-summary", markup=False)
            yield Static(self._error, id="new-error", classes="dialog-error", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Next", id="next", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#new-username", Input).focus()
        self._update_summary()

    def _update_summary(self) -> None:
        name = self.query_one("#new-username", Input).value.strip() or "<username>"
        self.query_one("#new-summary", Static).update(
            fmt.sanitize(f"Will create {self._home_base}/{name} and the group '{name}'. No password is set."))

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "new-username":
            self._update_summary()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "next":
            self._submit()
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)

    def _submit(self) -> None:
        shell = self.query_one("#new-shell", Select).value
        try:
            name = validate_username(self.query_one("#new-username", Input).value)
            comment = validate_gecos(self.query_one("#new-comment", Input).value)
            if name in RESERVED_NAMES or name.startswith(RESERVED_PREFIXES):
                raise ValidationError(f"'{name}' is reserved for system accounts.")
            if shell not in self._shells:
                raise ValidationError("Choose a login shell from the list.")
        except ValidationError as exc:
            self.query_one("#new-error", Static).update(str(exc))
            return
        self.dismiss(CreateRequest(name, str(shell), comment))


class UserDetailsScreen(ModalScreen[None]):
    """Read-only account details. ``render(sudo_rules)`` builds the text; ``load`` (if given) reads the
    sudo rules in a thread after the modal opens, and the text is re-rendered when they arrive."""

    BINDINGS = [Binding("escape", "close", "Close"), Binding("q", "close", "Close", show=False)]
    LOAD_GROUP = "details-sudo-rules"

    def __init__(self, render, sudo_rules: PrivilegedRead | None, load=None) -> None:
        super().__init__()
        self._details_text = render
        self.sudo_rules = sudo_rules
        self._load_rules = load

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog help-dialog"):
            yield Label("Account details (read-only)", classes="dialog-title", markup=False)
            with VerticalScroll(id="details-body"):
                yield Static(self._details_text(self.sudo_rules), id="details-text")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Close", id="close", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#close", Button).focus()
        if self._load_rules is not None:
            self.run_worker(self._load_rules, name=self.LOAD_GROUP, group=self.LOAD_GROUP, thread=True,
                            exit_on_error=False)

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        if event.worker.group != self.LOAD_GROUP:
            return
        if event.state is WorkerState.SUCCESS:
            self.sudo_rules = event.worker.result
        elif event.state is WorkerState.ERROR:
            self.sudo_rules = PrivilegedRead(error=f"reading the sudo rules failed: {event.worker.error}")
        else:
            return
        self.query_one("#details-text", Static).update(self._details_text(self.sudo_rules))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


def _sudo_rules_text(read: PrivilegedRead | None) -> Text:
    if read is None:
        return Text(SUDO_RULES_PENDING, "dim")
    if read.error:
        return fmt.plain(read.error, "dim" if read.error.startswith(NEEDS_SUDO) else "yellow")
    rules = read.values["rules"]
    if not rules.allowed:
        return Text("none: sudo refuses this account on this host")
    if not rules.rules:
        return Text("allowed, but sudo listed no rules", "yellow")
    text = Text("verified with sudo -l", "dim")
    for rule in rules.rules:
        text.append("\n  • ")
        text.append_text(fmt.plain(rule, "yellow" if "NOPASSWD" in rule else ""))
        if _FULL_ADMIN.fullmatch(fmt.sanitize(rule)):
            text.append("  (any command as any user: full administrator)", "red")
        elif "NOPASSWD" in rule:
            text.append("  (without a password)", "yellow")
    return text


# "(ALL) ALL", "(ALL : ALL) ALL", "(ALL:ALL) NOPASSWD: ALL"
_FULL_ADMIN = re.compile(r"\(ALL(?:\s*:\s*ALL)?\)\s+(?:NOPASSWD:\s*)?ALL")


def _capabilities_text(groups) -> Text:
    found = [g for g in GROUP_CAPABILITIES if g in groups]
    if not found:
        return Text("none of the sensitive groups", "dim")
    text = Text()
    for name in found:
        description, style = GROUP_CAPABILITIES[name]
        text.append("\n  • ")
        text.append_text(fmt.plain(name, "bold"))
        text.append(f": {description}", style)
    return text


def _selected_key(table: DataTable) -> str | None:
    if table.row_count == 0:
        return None
    try:
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
    except CellDoesNotExist:
        return None
