"""UFW inspection and control (Firewall Management, module 5, Stage 6.1).

Reads, all through the central runner and the ufw/sshd argument rules:

* ``sudo -n -- ufw status numbered`` (running rules) and ``ufw show added`` (rules while inactive);
* ``sudo -n -- sshd -T -C user=root,host=localhost,addr=127.0.0.1`` for the SSH port(s);
* /etc/default/ufw for the default policies (world-readable; no sudo).

The ufw and sshd reads need root, so they run only when sudo is already authenticated (never
prompting) and only on demand: when the view is shown, on 'r', and after a change.

Changes (with sudo): ``ufw --force enable``, ``ufw disable``, ``ufw allow|deny|limit PORT/PROTO``,
``ufw allow|deny|limit from SOURCE to any port PORT proto PROTO``, ``ufw --force delete N`` and, for
the Security module (Stage 7.2), ``ufw prepend deny from ADDRESS`` to block one host.
The same plan → confirm → execute pattern as the other modules: ``execute`` re-reads the firewall
and re-checks the policy (for a deletion: that rule N is still the rule that was confirmed, since
numbers shift when rules change), runs the command once (never retried), then reads the firewall
again and reports whether the change took effect. Every attempt is audited (module "firewall")
with a firewall_actions row and the state before and after.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from pyoctopus.core.errors import CommandNotAllowed, ValidationError
from pyoctopus.core.results import ActionResult, Outcome
from pyoctopus.core.runner import Runner
from pyoctopus.core.validators import (
    validate_block_address,
    validate_firewall_action,
    validate_firewall_source,
    validate_port,
    validate_protocol,
    validate_rule_number,
)
from pyoctopus.db.repositories import FirewallActionRepository
from pyoctopus.services.account_policy import Decision
from pyoctopus.services.audit import AuditService
from pyoctopus.services.firewall_policy import (
    DEFAULT_SSH_PORTS,
    BlockSpec,
    Rule,
    RuleSpec,
    check_add,
    check_block,
    check_delete,
    check_disable,
    check_enable,
    parse_defaults,
    parse_show_added,
    parse_ssh_ports,
    parse_status,
    ssh_client_addresses,
)

UFW_DEFAULTS = Path("/etc/default/ufw")
SUDO_NEEDED = "The firewall needs sudo authentication: press 'a' to authenticate, then try again."
SSHD_PORTS = ("sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1")
ACTIONS = ("enable", "disable", "rule_add", "rule_delete", "block_ip")


@dataclass(frozen=True)
class FirewallSnapshot:
    active: bool | None = None                 # None: could not be read
    rules: tuple[Rule, ...] = ()               # numbered when active, from 'show added' when inactive
    defaults: dict = field(default_factory=dict)
    ssh_ports: tuple[int, ...] | None = None   # None: unknown (22 assumed); () when sshd is not installed
    error: str | None = None
    notes: tuple[str, ...] = ()

    @property
    def effective_ssh_ports(self) -> tuple[int, ...]:
        return DEFAULT_SSH_PORTS if self.ssh_ports is None else self.ssh_ports

    def rule(self, number: int) -> Rule | None:
        return next((r for r in self.rules if r.number == number), None)

    def summary(self) -> dict:
        return {"active": self.active, "rules": [r.text for r in self.rules]}


@dataclass(frozen=True)
class FirewallPlan:
    action: str                                # enable | disable | rule_add | rule_delete | block_ip
    spec: RuleSpec | None = None               # rule_add
    number: int | None = None                  # rule_delete
    rule_text: str | None = None               # rule_delete: the rule the operator confirmed
    before: FirewallSnapshot = FirewallSnapshot()
    warnings: tuple[str, ...] = ()
    block: BlockSpec | None = None             # block_ip
    protected: tuple[str, ...] = ()            # block_ip: this session's SSH client address(es)

    def __post_init__(self) -> None:
        if self.action not in ACTIONS:
            raise ValueError(f"Unknown firewall action '{self.action}'.")
        if (self.spec is not None) != (self.action == "rule_add"):
            raise ValueError("A rule is required for, and only for, 'rule_add'.")
        if (self.number is not None) != (self.action == "rule_delete"):
            raise ValueError("A rule number is required for, and only for, 'rule_delete'.")
        if (self.block is not None) != (self.action == "block_ip"):
            raise ValueError("An address is required for, and only for, 'block_ip'.")

    @property
    def argv(self) -> tuple[str, ...]:
        if self.action == "enable":
            return ("ufw", "--force", "enable")
        if self.action == "disable":
            return ("ufw", "disable")
        if self.action == "rule_add":
            return self.spec.argv
        if self.action == "block_ip":
            return self.block.argv
        return ("ufw", "--force", "delete", str(self.number))

    @property
    def audit_action(self) -> str:
        return f"firewall.{self.action}"

    @property
    def target(self) -> str:
        if self.action == "rule_add":
            return self.spec.text
        if self.action == "rule_delete":
            return f"rule {self.number}: {self.rule_text}"
        if self.action == "block_ip":
            return self.block.text
        return "ufw"


@dataclass(frozen=True)
class FirewallPlanOutcome:
    plan: FirewallPlan | None
    decision: Decision


def parse_rule_spec(action: str, port: str, proto: str, source: str = "") -> RuleSpec:
    """Validate the add-rule form; raises ValidationError."""
    source = source.strip()
    return RuleSpec(validate_firewall_action(action), validate_port(port), validate_protocol(proto),
                    validate_firewall_source(source) if source and source.lower() not in ("any", "anywhere") else None)


class FirewallAdmin:
    def __init__(self, runner: Runner, audit: AuditService, actions: FirewallActionRepository, *,
                 sudo_available: Callable[[], bool], defaults_path: Path = UFW_DEFAULTS,
                 on_change: Callable[[], None] = lambda: None,
                 ssh_clients: Callable[[], tuple[str, ...]] = lambda: ssh_client_addresses(os.environ),
                 logged_in_from: Callable[[str], tuple[str, ...]] = lambda address: ()) -> None:
        self.runner = runner
        self.audit = audit
        self.actions = actions
        self.sudo_available = sudo_available
        self.defaults_path = defaults_path
        self.on_change = on_change              # e.g. invalidate the dashboard's cached live state
        self.ssh_clients = ssh_clients          # this session's SSH client address(es): never blocked
        self.logged_in_from = logged_in_from    # address -> users logged in from it (a warning)

    # ---- reading

    def defaults(self) -> tuple[dict, str | None]:
        try:
            return parse_defaults(self.defaults_path.read_text(encoding="utf-8", errors="replace")), None
        except OSError as exc:
            return {}, f"Default policies unavailable: cannot read {self.defaults_path} ({exc.strerror or exc})."

    def snapshot(self) -> FirewallSnapshot:
        defaults, defaults_error = self.defaults()
        notes = [defaults_error] if defaults_error else []
        if not self.sudo_available():
            return FirewallSnapshot(defaults=defaults, error="The rules need sudo authentication (press 'a').",
                                    notes=tuple(notes))
        status = self.runner.run(["ufw", "status", "numbered"], privileged=True, timeout=15)
        if not status.ok:
            return FirewallSnapshot(defaults=defaults, error=_failure("ufw status numbered", status), notes=tuple(notes))
        state, rules = parse_status(status.stdout)
        if state not in ("active", "inactive"):
            return FirewallSnapshot(defaults=defaults, error="Unexpected output from 'ufw status numbered'.",
                                    notes=tuple(notes))
        if state == "inactive":
            added = self.runner.run(["ufw", "show", "added"], privileged=True, timeout=15)
            if added.ok:
                rules = parse_show_added(added.stdout)
            else:
                notes.append(f"The saved rules could not be listed: {_failure('ufw show added', added)}")
        ssh_ports = self._ssh_ports(notes)
        return FirewallSnapshot(state == "active", tuple(rules), defaults, ssh_ports, notes=tuple(notes))

    def _ssh_ports(self, notes: list[str]) -> tuple[int, ...] | None:
        result = self.runner.run(list(SSHD_PORTS), privileged=True, timeout=10)
        if result.outcome is Outcome.ERROR and result.returncode is None:
            notes.append("sshd is not installed, so no SSH port needs protecting.")
            return ()
        ports = parse_ssh_ports(result.stdout) if result.ok else ()
        if not ports:
            notes.append("The SSH port could not be read ('sshd -T'); port 22 is assumed for anti-lockout checks.")
            return None
        return ports

    # ---- planning

    def _start(self) -> FirewallSnapshot | Decision:
        if not self.sudo_available():
            return Decision.refuse(SUDO_NEEDED)
        snap = self.snapshot()
        if snap.error:
            return Decision.refuse(f"The firewall state could not be read: {snap.error}")
        return snap

    def plan_toggle(self) -> FirewallPlanOutcome:
        """Enable an inactive firewall or disable an active one."""
        snap = self._start()
        if isinstance(snap, Decision):
            return FirewallPlanOutcome(None, snap)
        return self._decide(FirewallPlan("disable" if snap.active else "enable", before=snap))

    def plan_add(self, action: str, port: str, proto: str, source: str = "") -> FirewallPlanOutcome:
        try:
            spec = parse_rule_spec(action, port, proto, source)
        except ValidationError as exc:
            return FirewallPlanOutcome(None, Decision.refuse(str(exc)))
        snap = self._start()
        if isinstance(snap, Decision):
            return FirewallPlanOutcome(None, snap)
        return self._decide(FirewallPlan("rule_add", spec=spec, before=snap))

    def plan_delete(self, number: int | str) -> FirewallPlanOutcome:
        try:
            number = validate_rule_number(number)
        except ValidationError as exc:
            return FirewallPlanOutcome(None, Decision.refuse(str(exc)))
        snap = self._start()
        if isinstance(snap, Decision):
            return FirewallPlanOutcome(None, snap)
        rule = snap.rule(number)
        return self._decide(FirewallPlan("rule_delete", number=number, rule_text=rule.text if rule else None,
                                         before=snap))

    def plan_block_ip(self, ip: str, *, active_ssh_client_ip: str | None = None) -> FirewallPlanOutcome:
        """Block one host: ``ufw prepend deny from ADDRESS``. ``active_ssh_client_ip`` adds an address to
        protect besides the one detected from SSH_CONNECTION / SSH_CLIENT."""
        try:
            address = validate_block_address(ip)
        except ValidationError as exc:
            return FirewallPlanOutcome(None, Decision.refuse(str(exc)))
        protected = list(self.ssh_clients())
        if active_ssh_client_ip:
            protected += ssh_client_addresses({"SSH_CLIENT": active_ssh_client_ip})
        snap = self._start()
        if isinstance(snap, Decision):
            return FirewallPlanOutcome(None, snap)
        return self._decide(FirewallPlan("block_ip", block=BlockSpec(address), protected=tuple(protected),
                                         before=snap))

    def decision(self, plan: FirewallPlan, snap: FirewallSnapshot) -> Decision:
        if snap.active is None:
            return Decision.refuse(f"The firewall state could not be read: {snap.error}")
        ports = snap.effective_ssh_ports
        if plan.action == "enable":
            return check_enable(snap.active, list(snap.rules), snap.defaults, snap.ssh_ports)
        if plan.action == "disable":
            return check_disable(snap.active)
        if plan.action == "rule_add":
            return check_add(plan.spec, list(snap.rules), ports)
        if plan.action == "block_ip":
            return check_block(plan.block, list(snap.rules), active=snap.active,
                               protected=plan.protected + tuple(self.ssh_clients()),
                               ipv6_enabled=snap.defaults.get("ipv6") != "no",
                               logged_in=self.logged_in_from(plan.block.address))
        rule = snap.rule(plan.number)
        if rule is not None and plan.rule_text is not None and rule.text != plan.rule_text:
            return Decision.refuse(f"Rule {plan.number} has changed since it was shown (now '{rule.text}'); "
                                   "reload the list and choose again.")
        return check_delete(rule, plan.number, snap.active, list(snap.rules), ports)

    def _decide(self, plan: FirewallPlan) -> FirewallPlanOutcome:
        decision = self.decision(plan, plan.before)
        if not decision.allowed:
            return FirewallPlanOutcome(None, decision)
        return FirewallPlanOutcome(replace(plan, warnings=decision.warnings), decision)

    # ---- execution

    def _record_action(self, audit_id: int, plan: FirewallPlan) -> None:
        spec = plan.spec
        if plan.block is not None:
            self.actions.add(audit_id=audit_id, operation="deny", direction="in", protocol="any",
                             source=plan.block.address, rule_text=plan.block.text)
            return
        operation = {"enable": "enable", "disable": "disable", "rule_delete": "delete"}.get(plan.action)
        self.actions.add(audit_id=audit_id, operation=operation or spec.action, direction="in" if spec else None,
                         port=spec.port if spec else None, protocol=spec.proto if spec else None,
                         source=spec.source if spec else None,
                         rule_text=spec.text if spec else plan.rule_text)

    def record_cancelled(self, plan: FirewallPlan) -> int:
        audit_id = self.audit.record_cancelled(module="firewall", action=plan.audit_action, target=plan.target,
                                               command=plan.argv, privileged=True,
                                               details={"before": plan.before.summary()})
        self._record_action(audit_id, plan)
        return audit_id

    def execute(self, plan: FirewallPlan) -> ActionResult:
        details: dict = {"before": plan.before.summary()}
        with self.audit.record(module="firewall", action=plan.audit_action, target=plan.target, command=plan.argv,
                               privileged=True, details=details) as entry:
            self._record_action(entry.id, plan)
            if not self.sudo_available():
                entry.finish_outcome(Outcome.DENIED, "sudo is not authenticated; nothing was run.", details=details)
                return ActionResult(False, "Not done: sudo is not authenticated (press 'a').", Outcome.DENIED,
                                    audit_id=entry.id)
            now = self.snapshot()
            details["before"] = now.summary()
            decision = self.decision(plan, now)
            if not decision.allowed:
                reason = "; ".join(decision.reasons)
                entry.finish_outcome(Outcome.DENIED, f"Refused by the firewall policy: {reason}", details=details)
                return ActionResult(False, f"Not done: {reason}", Outcome.DENIED, audit_id=entry.id)
            try:
                result = self.runner.run(list(plan.argv), privileged=True, timeout=60)     # never retried
            except CommandNotAllowed as exc:
                entry.finish_outcome(Outcome.ERROR, str(exc), details=details)
                return ActionResult(False, f"Not done: {exc}", Outcome.ERROR, audit_id=entry.id)
            self.on_change()
            after = self.snapshot()
            details["after"] = after.summary() if after.error is None else {"error": after.error}
            report = self._report(plan, now, after, result.ok)
            output = (result.stderr or result.stdout).strip().splitlines()
            detail = output[0] if output else f"exit code {result.returncode}"
            message = None if result.ok and report is None else " ".join(
                part for part in ((None if result.ok else detail), report) if part)
            entry.finish(result, message=message, details=details)
        text = f"{plan.audit_action} {plan.target}"
        if result.ok:
            text += f": done.{' ' + report if report else ''}"
        else:
            text += f" failed: {detail}{' ' + report if report else ''}"
        return ActionResult(result.ok, text, result.outcome, details=details, audit_id=entry.id)

    @staticmethod
    def reached(plan: FirewallPlan, before: FirewallSnapshot, after: FirewallSnapshot) -> bool:
        if plan.action == "enable":
            return after.active is True
        if plan.action == "disable":
            return after.active is False
        if plan.action == "rule_add":
            return any(r.key() == plan.spec.key() for r in after.rules)
        if plan.action == "block_ip":
            return any(plan.block.blocked_by(r) for r in after.rules)
        count = sum(1 for r in before.rules if r.text == plan.rule_text)
        return sum(1 for r in after.rules if r.text == plan.rule_text) < count

    def _report(self, plan: FirewallPlan, before: FirewallSnapshot, after: FirewallSnapshot, ok: bool) -> str | None:
        if after.error:
            return f"The result could not be verified: {after.error}"
        reached = self.reached(plan, before, after)
        if ok and not reached:
            return "ufw succeeded, but verification found the change did not take effect."
        if not ok and reached:
            return "The firewall nevertheless changed. Nothing was retried."
        if not ok:
            return "The firewall is unchanged. Nothing was retried."
        return None


def users_logged_in_from(sessions, address: str) -> tuple[str, ...]:
    """Users with a login session whose remote host is ``address`` (from SystemMonitor.sessions())."""
    users = set()
    for session in sessions.sessions:
        try:
            host = str(ipaddress.ip_address((session.host or "").split("%")[0]))
        except ValueError:
            continue
        if host == address:
            users.add(session.user or "?")
    return tuple(sorted(users))


def _failure(command: str, result) -> str:
    if result.outcome is Outcome.DENIED:
        return f"sudo refused '{command}' (authentication expired or not permitted)."
    if result.outcome is Outcome.TIMEOUT:
        return f"'{command}' timed out."
    if result.outcome is Outcome.ERROR and result.returncode is None:
        return "ufw is not installed."
    message = (result.stderr or result.stdout).strip().splitlines()
    return f"'{command}' failed: {message[0] if message else f'exit code {result.returncode}'}"
