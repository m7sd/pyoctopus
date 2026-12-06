"""Creating and deleting local groups (User & Access, Stage 8.2).

The same plan → confirm → execute → verify pattern as the account changes:

* create: ``groupadd -- GROUP``. groupadd picks the next free GID in GID_MIN..GID_MAX (login.defs);
  no GID, --system, --non-unique or --force option is ever passed. Refused when the name is invalid,
  reserved for system groups, already a group (locally or in any NSS source such as LDAP), or the
  name of an existing user (useradd --user-group would later clash with it).
* delete: ``groupdel -- GROUP``, after the administrator types the group name. Refused for system
  groups (GID outside GID_MIN..GID_MAX), protected names (sudo, adm, docker …), groups that are any
  user's primary group (groupdel would refuse; deleting the user is the way), and groups unknown
  locally. Supplementary members are listed in the confirmation: they lose the membership.

``execute`` re-reads /etc/group and re-checks these rules, checks sudo, runs the command once (never
retried), reads /etc/group again and reports whether the group now exists as expected. Every attempt
is audited (module "users", actions group.create / group.delete) with a user_activity row whose
group_name is the group (username is empty for group operations).
"""

from __future__ import annotations

import grp
from collections.abc import Callable
from dataclasses import dataclass, replace

from pyoctopus.core.command_rules import PROTECTED_GROUP_NAMES
from pyoctopus.core.errors import CommandNotAllowed, ValidationError
from pyoctopus.core.results import ActionResult, Outcome
from pyoctopus.core.runner import Runner
from pyoctopus.core.validators import validate_group_name
from pyoctopus.db.repositories import UserActivityRepository
from pyoctopus.services.account_policy import Decision
from pyoctopus.services.accounts import AccountReader, AccountSnapshot
from pyoctopus.services.audit import AuditService
from pyoctopus.services.user_admin import RESERVED_NAMES, RESERVED_PREFIXES

GROUP_ACTIONS = {"group_create": "group.create", "group_delete": "group.delete"}
SUDO_NEEDED = "Changing groups needs sudo authentication: press 'a' to authenticate, then try again."


def nss_group_exists(name: str) -> bool:
    """True if any NSS source (files, LDAP, SSSD …) knows a group with this name."""
    try:
        grp.getgrnam(name)
    except KeyError:
        return False
    return True


@dataclass(frozen=True)
class GroupPlan:
    action: str                          # group_create | group_delete
    name: str
    warnings: tuple[str, ...] = ()
    members: tuple[str, ...] = ()        # delete: supplementary members shown in the confirmation
    gid: int | None = None               # delete: the GID that was confirmed

    def __post_init__(self) -> None:
        if self.action not in GROUP_ACTIONS:
            raise ValueError(f"Unknown group action '{self.action}'.")

    @property
    def argv(self) -> tuple[str, ...]:
        return ("groupadd" if self.action == "group_create" else "groupdel", "--", self.name)

    @property
    def audit_command(self) -> list[str]:
        return ["sudo", "-n", "--", *self.argv]

    @property
    def audit_action(self) -> str:
        return GROUP_ACTIONS[self.action]

    @property
    def typed_confirmation(self) -> bool:
        return self.action == "group_delete"


@dataclass(frozen=True)
class GroupPlanOutcome:
    plan: GroupPlan | None
    decision: Decision


def check_create(name: str, snapshot: AccountSnapshot, nss_exists: Callable[[str], bool]) -> Decision:
    if not snapshot.complete:
        return Decision.refuse("Account information is incomplete: " + "; ".join(snapshot.errors))
    if name in RESERVED_NAMES or name in PROTECTED_GROUP_NAMES or name.startswith(RESERVED_PREFIXES):
        return Decision.refuse(f"'{name}' is reserved for system groups.")
    if snapshot.group(name):
        return Decision.refuse(f"A group named '{name}' already exists.")
    if snapshot.user(name):
        return Decision.refuse(f"'{name}' is the name of a user; a group of that name would be mistaken for "
                               "their personal group.")
    if nss_exists(name):
        return Decision.refuse(f"'{name}' already exists in the system group database (an NSS source such as LDAP).")
    low, high = snapshot.gid_range.minimum, snapshot.gid_range.maximum
    return Decision(True, warnings=(f"groupadd gives it the next free GID between {low} and {high}. Add members "
                                    "with 'g' on the Users tab.",))


def check_delete(name: str, snapshot: AccountSnapshot, confirmed_gid: int | None = None) -> Decision:
    if not snapshot.complete:
        return Decision.refuse("Account information is incomplete: " + "; ".join(snapshot.errors))
    group = snapshot.group(name)
    if group is None:
        return Decision.refuse(f"'{name}' is not a local group.")
    if confirmed_gid is not None and group.gid != confirmed_gid:
        return Decision.refuse(f"The group '{name}' changed since it was shown (GID {confirmed_gid} is now "
                               f"{group.gid}); reload the list and choose again.")
    if name in PROTECTED_GROUP_NAMES or name in RESERVED_NAMES:
        return Decision.refuse(f"'{name}' is a protected system group.")
    if not snapshot.is_user_group(group):
        low, high = snapshot.gid_range.minimum, snapshot.gid_range.maximum
        return Decision.refuse(f"'{name}' (GID {group.gid}) is a system group; only groups with GIDs {low}-{high} "
                               "can be deleted.")
    primary = sorted(u.name for u in snapshot.users if u.gid == group.gid)
    if primary:
        return Decision.refuse(f"'{name}' is the primary group of {', '.join(primary)}; delete or change that "
                               "user first.")
    warnings = []
    if group.members:
        warnings.append(f"Members who lose this group: {', '.join(group.members)}. Their open sessions keep it "
                        "until they log out.")
    warnings.append(f"Files owned by GID {group.gid} keep that number; a group created later may reuse it and "
                    "would then own them.")
    return Decision(True, warnings=tuple(warnings))


class GroupAdmin:
    def __init__(self, runner: Runner, audit: AuditService, activity: UserActivityRepository,
                 reader: AccountReader, *, sudo_available: Callable[[], bool],
                 nss_exists: Callable[[str], bool] = nss_group_exists) -> None:
        self.runner = runner
        self.audit = audit
        self.activity = activity
        self.reader = reader
        self.sudo_available = sudo_available
        self.nss_exists = nss_exists

    # ---- planning

    def plan_create(self, name: str) -> GroupPlanOutcome:
        if not self.sudo_available():
            return GroupPlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        try:
            name = validate_group_name(name)
        except ValidationError as exc:
            return GroupPlanOutcome(None, Decision.refuse(str(exc)))
        return self._decide(GroupPlan("group_create", name))

    def plan_delete(self, name: str) -> GroupPlanOutcome:
        if not self.sudo_available():
            return GroupPlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        snapshot = self.reader.snapshot()
        group = snapshot.group(name)
        plan = GroupPlan("group_delete", name, members=group.members if group else (),
                         gid=group.gid if group else None)
        return self._decide(plan, snapshot)

    def decision(self, plan: GroupPlan, snapshot: AccountSnapshot) -> Decision:
        if plan.action == "group_create":
            return check_create(plan.name, snapshot, self.nss_exists)
        return check_delete(plan.name, snapshot, plan.gid)

    def _decide(self, plan: GroupPlan, snapshot: AccountSnapshot | None = None) -> GroupPlanOutcome:
        decision = self.decision(plan, snapshot or self.reader.snapshot())
        if not decision.allowed:
            return GroupPlanOutcome(None, decision)
        return GroupPlanOutcome(replace(plan, warnings=decision.warnings), decision)

    # ---- execution

    def record_cancelled(self, plan: GroupPlan) -> int:
        audit_id = self.audit.record_cancelled(module="users", action=plan.audit_action, target=plan.name,
                                               command=plan.argv, privileged=True)
        self.activity.add(audit_id=audit_id, username=None, operation=plan.action, group_name=plan.name)
        return audit_id

    def execute(self, plan: GroupPlan) -> ActionResult:
        details: dict = {"gid": plan.gid, "members": list(plan.members)} if plan.action == "group_delete" else {}
        with self.audit.record(module="users", action=plan.audit_action, target=plan.name, command=plan.argv,
                               privileged=True, details=details or None) as entry:
            self.activity.add(audit_id=entry.id, username=None, operation=plan.action, group_name=plan.name)
            decision = self.decision(plan, self.reader.snapshot())
            if not decision.allowed:
                reason = "; ".join(decision.reasons)
                entry.finish_outcome(Outcome.DENIED, f"Refused by the protection policy: {reason}")
                return ActionResult(False, f"Not done: {reason}", Outcome.DENIED, audit_id=entry.id)
            if not self.sudo_available():
                entry.finish_outcome(Outcome.DENIED, "sudo is not authenticated; nothing was run.")
                return ActionResult(False, "Not done: sudo is not authenticated (press 'a').", Outcome.DENIED,
                                    audit_id=entry.id)
            try:
                result = self.runner.run(list(plan.argv), privileged=True)               # never retried
            except CommandNotAllowed as exc:
                entry.finish_outcome(Outcome.ERROR, str(exc))
                return ActionResult(False, f"Not done: {exc}", Outcome.ERROR, audit_id=entry.id)
            after = self.reader.snapshot().group(plan.name)
            found = {"exists": after is not None, "gid": after.gid if after else None}
            wanted = plan.action == "group_create"
            report = None
            if result.ok and found["exists"] != wanted:
                report = (f"{plan.argv[0]} succeeded, but verification found the group "
                          f"{'does not exist' if wanted else 'still exists'}.")
            elif not result.ok:
                changed = found["exists"] == wanted
                report = ("The group nevertheless changed. Nothing was retried." if changed
                          else "The groups are unchanged. Nothing was retried.")
            output = (result.stderr or result.stdout).strip().splitlines()
            detail = output[0] if output else f"exit code {result.returncode}"
            message = None if result.ok and report is None else " ".join(
                part for part in ((None if result.ok else detail), report) if part)
            entry.finish(result, message=message, details={**details, "verification": found})
        text = f"{plan.audit_action} {plan.name}"
        if result.ok:
            text += f": done.{' ' + report if report else ''}"
            if found["gid"] is not None and wanted:
                text = text.replace(": done.", f": done (GID {found['gid']}).", 1)
        else:
            text += f" failed: {detail} {report}"
        return ActionResult(result.ok, text, result.outcome, audit_id=entry.id, details={"verification": found})
