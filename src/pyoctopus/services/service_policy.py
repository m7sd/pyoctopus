"""Safety rules for systemd service changes (Service Management, Stage 5.1). Pure: no I/O.

Rules, applied when a plan is built and again just before it runs (against freshly read state):

* Protected services (the core of the OS, remote access and the desktop) can never be stopped or
  disabled from PyOctopus. They may be restarted, with a high-severity warning: restarting sshd, for
  example, keeps existing sessions, while stopping it would block every new login.
* An action that would do nothing, or that systemd itself would refuse, is refused with the reason:
  starting an active unit, stopping an inactive one, enabling a unit that is already enabled or
  cannot be enabled (static, indirect, generated, transient, alias, masked …), and so on.
* Units that are not loaded (not-found, bad-setting, error) or masked are not changed at all.
"""

from __future__ import annotations

from dataclasses import dataclass

from pyoctopus.services.account_policy import Decision

ACTIONS = ("start", "stop", "restart", "enable", "disable")
LIFECYCLE = ("start", "stop", "restart")
BOOT = ("enable", "disable")

PROTECTED_SERVICES = frozenset({
    "systemd-journald.service", "systemd-logind.service", "systemd-udevd.service", "dbus.service",
    "dbus-broker.service", "polkit.service", "NetworkManager.service", "systemd-networkd.service",
    "systemd-resolved.service", "ssh.service", "sshd.service", "gdm.service", "gdm3.service",
    "getty@tty1.service", "systemd-user-sessions.service",
})
# Instances of these templates are protected too: user@UID.service runs each logged-in user's session manager.
PROTECTED_PREFIXES = ("user@", "user-runtime-dir@")
REMOTE_ACCESS = frozenset({"ssh.service", "sshd.service"})

ACTIVE_STATES = frozenset({"active", "activating", "reloading", "refreshing"})
STOPPED_STATES = frozenset({"inactive", "failed"})
# UnitFileState values that 'systemctl enable/disable' cannot change, with the reason shown.
NOT_TOGGLEABLE = {
    "static": "it has no [Install] section, so it is started only by other units or sockets",
    "indirect": "it is enabled through other units (Also= in its [Install] section)",
    "generated": "it is generated at boot by a systemd generator (e.g. from /etc/fstab)",
    "transient": "it was created at runtime and has no unit file",
    "alias": "it is an alias of another unit; change that unit instead",
    "masked": "it is masked (PyOctopus does not unmask units)",
    "masked-runtime": "it is masked until the next boot (PyOctopus does not unmask units)",
    "linked": "its unit file is linked from outside the unit search path",
    "linked-runtime": "its unit file is linked from outside the unit search path",
    "enabled-runtime": "it is enabled only until the next boot",
    "bad": "its unit file is invalid",
}


@dataclass(frozen=True)
class ServiceState:
    """``systemctl show`` properties for one unit."""

    unit: str
    load: str = ""             # LoadState: loaded, not-found, masked, bad-setting, error …
    active: str = ""           # ActiveState: active, inactive, failed, activating …
    sub: str = ""              # SubState: running, exited, dead …
    file_state: str = ""       # UnitFileState: enabled, disabled, static, masked …
    description: str = ""
    can_start: bool = True
    can_stop: bool = True
    fragment: str = ""
    main_pid: int = 0

    def summary(self) -> dict:
        return {"load": self.load, "active": self.active, "sub": self.sub, "boot": self.file_state}


def is_protected(unit: str) -> bool:
    return unit in PROTECTED_SERVICES or unit.startswith(PROTECTED_PREFIXES)


def check(action: str, state: ServiceState) -> Decision:
    """Whether ``action`` may run on a unit in ``state``; the warnings are shown in the confirmation."""
    if action not in ACTIONS:
        raise ValueError(f"Unknown service action '{action}'.")
    unit = state.unit
    if state.load == "masked" or state.file_state in ("masked", "masked-runtime"):
        return Decision.refuse(f"{unit} is masked; PyOctopus does not unmask units.")
    if state.load != "loaded":
        return Decision.refuse(f"{unit} is not loaded ({state.load or 'unknown'}); there is no unit to change.")
    protected = is_protected(unit)
    if protected and action in ("stop", "disable"):
        what = "remote SSH access" if unit in REMOTE_ACCESS else "core system functions"
        return Decision.refuse(f"{unit} is a protected service: stopping or disabling it could cut off {what}. "
                               "Change it from a console session if you really must.")
    if action in LIFECYCLE:
        return _lifecycle(action, state, protected)
    return _boot(action, state)


def _lifecycle(action: str, state: ServiceState, protected: bool) -> Decision:
    unit, active = state.unit, state.active
    if action == "start":
        if active in ACTIVE_STATES:
            return Decision.refuse(f"{unit} is already {active}.")
        if not state.can_start:
            return Decision.refuse(f"{unit} refuses manual starts (RefuseManualStart or no ExecStart).")
        return Decision(True)
    if action == "stop":
        if active in STOPPED_STATES:
            return Decision.refuse(f"{unit} is already {active}.")
        if not state.can_stop:
            return Decision.refuse(f"{unit} refuses manual stops (RefuseManualStop).")
        warnings = ["Stopping a service ends its processes; anything that depends on it may stop too."]
        if state.file_state == "enabled":
            warnings.append("It is still enabled, so it will start again at the next boot.")
        return Decision(True, warnings=tuple(warnings))
    # restart
    if active not in ACTIVE_STATES and active != "failed":
        return Decision.refuse(f"{unit} is {active or 'not running'}; use start instead.")
    if not (state.can_start and state.can_stop):
        return Decision.refuse(f"{unit} refuses manual starts or stops, so it cannot be restarted.")
    warnings = ["Restarting briefly stops the service; its clients may see errors meanwhile."]
    if protected:
        warnings.insert(0, f"HIGH RISK: {unit} is a protected core service. A restart briefly interrupts it"
                           + (" (existing SSH sessions keep running, but a configuration error could block new "
                              "logins: run 'sudo sshd -t' first)." if unit in REMOTE_ACCESS
                              else "; logging, logins, networking or the desktop may be disrupted."))
    return Decision(True, warnings=tuple(warnings))


def _boot(action: str, state: ServiceState) -> Decision:
    unit, file_state = state.unit, state.file_state
    if file_state in NOT_TOGGLEABLE:
        return Decision.refuse(f"{unit} cannot be {action}d: {NOT_TOGGLEABLE[file_state]}.")
    if action == "enable":
        if file_state == "enabled":
            return Decision.refuse(f"{unit} is already enabled.")
        if file_state != "disabled":
            return Decision.refuse(f"{unit} has boot state '{file_state or 'unknown'}' and cannot be enabled here.")
        note = "" if state.active in ACTIVE_STATES else " It is not started now: use start for that."
        return Decision(True, warnings=(f"{unit} will start automatically at boot.{note}",))
    if file_state == "disabled":
        return Decision.refuse(f"{unit} is already disabled.")
    if file_state != "enabled":
        return Decision.refuse(f"{unit} has boot state '{file_state or 'unknown'}' and cannot be disabled here.")
    note = " It keeps running now: use stop for that." if state.active in ACTIVE_STATES else ""
    return Decision(True, warnings=(f"{unit} will no longer start at boot.{note}",))
