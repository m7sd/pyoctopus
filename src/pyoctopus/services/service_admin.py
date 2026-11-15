"""Systemd service inspection and control (Service Management, module 4, Stage 5.1).

Read-only (unprivileged), through the central runner and the systemctl argument rule:

    systemctl list-units --type=service --all --no-legend --no-pager --plain     loaded units
    systemctl list-unit-files --type=service --no-legend --no-pager              boot state of every unit file
    systemctl show --property=… -- UNIT.service                                  state of one unit
    systemctl status --no-pager --lines=20 -- UNIT.service                       details for the operator

Changes, with sudo: ``systemctl start|stop|restart|enable|disable -- UNIT.service``.

The same plan → confirm → execute pattern as account changes: the plan reads the unit's current
state and applies service_policy.check (protected services, no-op actions); ``execute`` reads the
state again and re-checks before running, runs the command once (never retried), then reads the
state again and reports whether the expected transition happened. Every attempt is audited under
module "services" with the state before and after.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pyoctopus.core.command_rules import SYSTEMCTL_PROPERTIES
from pyoctopus.core.errors import CommandNotAllowed, ValidationError
from pyoctopus.core.results import ActionResult, Outcome
from pyoctopus.core.runner import Runner
from pyoctopus.core.validators import validate_service_unit
from pyoctopus.services.account_policy import Decision
from pyoctopus.services.audit import AuditService
from pyoctopus.services.service_policy import ACTIONS, ACTIVE_STATES, STOPPED_STATES, ServiceState, check

LIST_UNITS = ("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain")
LIST_FILES = ("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager")
SUDO_NEEDED = "Changing a service needs sudo authentication: press 'a' to authenticate, then try again."
_MARKERS = {"●", "*", "×", "○"}


@dataclass(frozen=True)
class ServiceRow:
    unit: str
    load: str
    active: str
    sub: str
    boot: str          # UnitFileState from list-unit-files ("" when the unit has no unit file)
    description: str

    @property
    def template(self) -> bool:
        return self.unit.endswith("@.service")


@dataclass(frozen=True)
class ServiceList:
    services: tuple[ServiceRow, ...] = ()
    error: str | None = None
    notes: tuple[str, ...] = ()

    def get(self, unit: str) -> ServiceRow | None:
        return next((s for s in self.services if s.unit == unit), None)


@dataclass(frozen=True)
class ServicePlan:
    action: str
    unit: str
    before: ServiceState
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.action not in ACTIONS:
            raise ValueError(f"Unknown service action '{self.action}'.")
        validate_service_unit(self.unit)

    @property
    def argv(self) -> tuple[str, ...]:
        return ("systemctl", self.action, "--", self.unit)

    @property
    def audit_action(self) -> str:
        return f"service.{self.action}"


@dataclass(frozen=True)
class ServicePlanOutcome:
    plan: ServicePlan | None
    decision: Decision


# --------------------------------------------------------------------------- parsers

def parse_list_units(text: str) -> dict[str, tuple[str, str, str, str]]:
    """UNIT LOAD ACTIVE SUB DESCRIPTION -> {unit: (load, active, sub, description)}."""
    units = {}
    for line in text.splitlines():
        fields = line.split(None, 4)
        if fields and fields[0] in _MARKERS:
            fields = line.split(None, 5)[1:]
        if len(fields) >= 4 and fields[0].endswith(".service"):
            units[fields[0]] = (fields[1], fields[2], fields[3], fields[4].strip() if len(fields) > 4 else "")
    return units


def parse_list_unit_files(text: str) -> dict[str, str]:
    """UNIT STATE [PRESET] -> {unit: state}."""
    files = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0].endswith(".service"):
            files[fields[0]] = fields[1]
    return files


def parse_show(unit: str, text: str) -> ServiceState:
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip()
    pid = values.get("MainPID", "0")
    return ServiceState(
        unit=unit, load=values.get("LoadState", ""), active=values.get("ActiveState", ""),
        sub=values.get("SubState", ""), file_state=values.get("UnitFileState", ""),
        description=values.get("Description", ""), can_start=values.get("CanStart", "yes") == "yes",
        can_stop=values.get("CanStop", "yes") == "yes", fragment=values.get("FragmentPath", ""),
        main_pid=int(pid) if pid.isascii() and pid.isdigit() else 0)


def merge(units: dict, files: dict) -> tuple[ServiceRow, ...]:
    """Loaded units plus unit files that are not loaded (e.g. disabled, inactive services)."""
    rows = [ServiceRow(name, load, active, sub, files.get(name, ""), description)
            for name, (load, active, sub, description) in units.items()]
    rows += [ServiceRow(name, "not-loaded", "inactive", "dead", state, "")
             for name, state in files.items() if name not in units]
    return tuple(sorted(rows, key=lambda r: r.unit.lower()))


def _failure(command: str, result) -> str:
    if result.outcome is Outcome.TIMEOUT:
        return f"'{command}' timed out."
    message = (result.stderr or result.stdout).strip().splitlines()
    detail = message[0] if message else f"exit code {result.returncode}"
    if "not been booted with systemd" in detail or "Failed to connect to bus" in detail:
        return "systemd is not running on this system (container or chroot?)."
    return f"'{command}' failed: {detail}"


# --------------------------------------------------------------------------- service

class ServiceAdmin:
    def __init__(self, runner: Runner, audit: AuditService, *, sudo_available: Callable[[], bool]) -> None:
        self.runner = runner
        self.audit = audit
        self.sudo_available = sudo_available

    # ---- reading (unprivileged)

    def list_services(self) -> ServiceList:
        units = self.runner.run(list(LIST_UNITS), timeout=15)
        if not units.ok:
            return ServiceList(error=_failure("systemctl list-units", units))
        files = self.runner.run(list(LIST_FILES), timeout=15)
        notes = ()
        file_states = parse_list_unit_files(files.stdout) if files.ok else {}
        if not files.ok:
            notes = (f"Boot states unavailable: {_failure('systemctl list-unit-files', files)}",)
        return ServiceList(merge(parse_list_units(units.stdout), file_states), notes=notes)

    def state(self, unit: str) -> ServiceState | str:
        """The unit's current state, or why it could not be read."""
        try:
            unit = validate_service_unit(unit)
        except ValidationError as exc:
            return str(exc)
        result = self.runner.run(["systemctl", "show", f"--property={SYSTEMCTL_PROPERTIES}", "--", unit],
                                 timeout=10)
        if not result.ok:
            return _failure(f"systemctl show -- {unit}", result)
        state = parse_show(unit, result.stdout)
        if not state.load:
            return f"Unexpected output from 'systemctl show -- {unit}'."
        return state

    def status_text(self, unit: str) -> str:
        """``systemctl status`` output for the details view (it exits 3 for inactive units: still shown)."""
        try:
            unit = validate_service_unit(unit)
        except ValidationError as exc:
            return str(exc)
        result = self.runner.run(["systemctl", "status", "--no-pager", "--lines=20", "--", unit], timeout=10)
        if result.stdout.strip():
            return result.stdout
        return _failure(f"systemctl status -- {unit}", result)

    # ---- planning

    def options(self, unit: str) -> tuple[ServiceState | str, dict[str, Decision]]:
        """Current state and the policy decision for every action (for the chooser)."""
        state = self.state(unit)
        if isinstance(state, str):
            return state, {}
        return state, {action: check(action, state) for action in ACTIONS}

    def plan(self, action: str, unit: str) -> ServicePlanOutcome:
        if action not in ACTIONS:
            raise ValueError(f"Unknown service action '{action}'.")
        if not self.sudo_available():
            return ServicePlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        state = self.state(unit)
        if isinstance(state, str):
            return ServicePlanOutcome(None, Decision.refuse(f"The state of {unit} could not be read: {state}"))
        decision = check(action, state)
        if not decision.allowed:
            return ServicePlanOutcome(None, decision)
        return ServicePlanOutcome(ServicePlan(action, state.unit, state, decision.warnings), decision)

    # ---- execution

    def record_cancelled(self, plan: ServicePlan) -> int:
        return self.audit.record_cancelled(module="services", action=plan.audit_action, target=plan.unit,
                                           command=plan.argv, privileged=True,
                                           details={"before": plan.before.summary()})

    def execute(self, plan: ServicePlan) -> ActionResult:
        details = {"before": plan.before.summary()}
        with self.audit.record(module="services", action=plan.audit_action, target=plan.unit, command=plan.argv,
                               privileged=True, details=details) as entry:
            now = self.state(plan.unit)
            if isinstance(now, str):
                entry.finish_outcome(Outcome.ERROR, f"State could not be read before running: {now}", details=details)
                return ActionResult(False, f"Not done: {now}", Outcome.ERROR, audit_id=entry.id)
            decision = check(plan.action, now)
            details["before"] = now.summary()
            if not decision.allowed:
                reason = "; ".join(decision.reasons)
                entry.finish_outcome(Outcome.DENIED, f"Refused by the service policy: {reason}", details=details)
                return ActionResult(False, f"Not done: {reason}", Outcome.DENIED, audit_id=entry.id)
            if not self.sudo_available():
                entry.finish_outcome(Outcome.DENIED, "sudo is not authenticated; nothing was run.", details=details)
                return ActionResult(False, "Not done: sudo is not authenticated (press 'a').", Outcome.DENIED,
                                    audit_id=entry.id)
            try:
                result = self.runner.run(list(plan.argv), privileged=True, timeout=90)     # never retried
            except CommandNotAllowed as exc:
                entry.finish_outcome(Outcome.ERROR, str(exc), details=details)
                return ActionResult(False, f"Not done: {exc}", Outcome.ERROR, audit_id=entry.id)
            after = self.state(plan.unit)
            details["after"] = after.summary() if isinstance(after, ServiceState) else {"error": after}
            report = self._report(plan, after, result.ok)
            output = (result.stderr or result.stdout).strip().splitlines()
            detail = output[0] if output else f"exit code {result.returncode}"
            message = None if result.ok and report is None else " ".join(
                part for part in ((None if result.ok else detail), report) if part)
            entry.finish(result, message=message, details=details)
        text = f"{plan.audit_action} {plan.unit}"
        if result.ok:
            text += f": done.{' ' + report if report else ''}"
        else:
            text += f" failed: {detail}{' ' + report if report else ''}"
        return ActionResult(result.ok, text, result.outcome, details=details, audit_id=entry.id)

    @staticmethod
    def reached(action: str, state: ServiceState) -> bool:
        return {"start": state.active in ACTIVE_STATES, "restart": state.active in ACTIVE_STATES,
                "stop": state.active in STOPPED_STATES, "enable": state.file_state == "enabled",
                "disable": state.file_state == "disabled"}[action]

    def _report(self, plan: ServicePlan, after: ServiceState | str, ok: bool) -> str | None:
        if isinstance(after, str):
            return f"The result could not be verified: {after}"
        reached = self.reached(plan.action, after)
        now = f"(now {after.active}/{after.sub}, boot {after.file_state or 'n/a'})"
        if ok and not reached:
            return f"systemctl succeeded, but verification found {plan.unit} did not {plan.action} as expected {now}."
        if not ok and reached:
            return f"{plan.unit} nevertheless appears to have done it {now}. Nothing was retried."
        if not ok:
            return f"{plan.unit} is unchanged {now}. Nothing was retried."
        return None

