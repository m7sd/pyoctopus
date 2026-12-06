"""Shared services handed to the UI: one database, one runner, one audit trail."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from pyoctopus.config import Settings
from pyoctopus.core.preflight import PreflightCheck
from pyoctopus.core.privilege import PrivilegeStatus
from pyoctopus.core.runner import Runner
from pyoctopus.db.database import Database
from pyoctopus.db.repositories import SystemEventRepository
from pyoctopus.services.accounts import AccountReader
from pyoctopus.services.alerts import ThresholdAlerter
from pyoctopus.services.audit import AuditService
from pyoctopus.services.firewall_status import UfwStatusReader
from pyoctopus.services.monitoring import ProcessTerminator, SystemMonitor
from pyoctopus.services.firewall_admin import FirewallAdmin
from pyoctopus.services.group_admin import GroupAdmin
from pyoctopus.services.reporting import AuditReporter
from pyoctopus.services.security_audit import SecurityScanner
from pyoctopus.services.service_admin import ServiceAdmin
from pyoctopus.services.service_status import ServiceStatusReader
from pyoctopus.services.user_admin import AccountAdmin

log = logging.getLogger(__name__)


@dataclass
class AppContext:
    settings: Settings
    db: Database
    runner: Runner
    audit: AuditService
    system_events: SystemEventRepository
    privileges: PrivilegeStatus
    preflight: list[PreflightCheck]
    monitor: SystemMonitor
    firewall: UfwStatusReader
    terminator: ProcessTerminator
    alerter: ThresholdAlerter
    services: ServiceStatusReader
    accounts: AccountReader
    # Set by attach_account_admin(): it needs this context's live sudo state.
    account_admin: AccountAdmin | None = field(default=None)
    # Set by attach_service_admin() (Service Management, Stage 5.1).
    service_admin: ServiceAdmin | None = field(default=None)
    # Set by attach_firewall_admin() (Firewall Management, Stage 6.1).
    firewall_admin: FirewallAdmin | None = field(default=None)
    # Set by attach_security_scanner() (Security, Stage 7.1).
    security_scanner: SecurityScanner | None = field(default=None)
    # Set by attach_reporting() (Audit & Reporting, Stage 8.1).
    reporting: AuditReporter | None = field(default=None)
    # Set by attach_account_admin() too (groups, Stage 8.2).
    group_admin: GroupAdmin | None = field(default=None)

    def __post_init__(self) -> None:
        self._sudo_lock = threading.RLock()
        # Called once each time sudo goes from authenticated to not authenticated because sudo itself
        # refused a command (any thread). The app refreshes its header and views from here.
        self.sudo_lost_listeners: list[Callable[[], None]] = []
        self.runner.on_sudo_refused = self.sudo_refused

    @property
    def sudo_available(self) -> bool:
        return self.privileges.is_root or self.privileges.sudo_cached

    def sudo_refused(self) -> None:
        """sudo refused a privileged command for want of credentials: the cached credentials expired
        (sudo's timestamp timeout) or were revoked ('sudo -k' elsewhere). From now on PyOctopus treats
        sudo as not authenticated, so plans say "press 'a'" instead of failing, and the listeners are
        told once. No extra sudo call is made to find out: the refusal itself is the evidence."""
        with self._sudo_lock:
            if self.privileges.is_root or not self.privileges.sudo_cached:
                return
            self.privileges = replace(self.privileges, sudo_cached=False)
        # Outside the lock: the caller may hold another lock (the firewall reader's, around 'ufw status'),
        # and another thread may be waiting for that one while holding this.
        self.firewall.invalidate()
        log.info("sudo refused a privileged command: the cached credentials expired or were revoked")
        for listener in list(self.sudo_lost_listeners):
            listener()

    def attach_account_admin(self, session_users: frozenset[str], **overrides) -> AccountAdmin:
        from pyoctopus.db.repositories import UserActivityRepository
        from pyoctopus.services.account_policy import ProtectionPolicy
        from pyoctopus.services.user_admin import logged_in_users
        self.account_admin = AccountAdmin(
            self.runner, self.audit, UserActivityRepository(self.db), self.accounts,
            ProtectionPolicy(session_users), sudo_available=lambda: self.sudo_available,
            logged_in=lambda: logged_in_users(self.monitor), **overrides)
        group_overrides = {"nss_exists": overrides["nss_exists"]} if "nss_exists" in overrides else {}
        self.group_admin = GroupAdmin(self.runner, self.audit, UserActivityRepository(self.db), self.accounts,
                                      sudo_available=lambda: self.sudo_available, **group_overrides)
        return self.account_admin

    def attach_service_admin(self) -> ServiceAdmin:
        self.service_admin = ServiceAdmin(self.runner, self.audit, sudo_available=lambda: self.sudo_available)
        return self.service_admin

    def attach_firewall_admin(self, **overrides) -> FirewallAdmin:
        from pyoctopus.db.repositories import FirewallActionRepository
        from pyoctopus.services.firewall_admin import users_logged_in_from
        overrides.setdefault("logged_in_from", lambda address: users_logged_in_from(self.monitor.sessions(), address))
        self.firewall_admin = FirewallAdmin(self.runner, self.audit, FirewallActionRepository(self.db),
                                            sudo_available=lambda: self.sudo_available,
                                            on_change=self.firewall.invalidate, **overrides)
        return self.firewall_admin

    def attach_security_scanner(self, **overrides) -> SecurityScanner:
        from pyoctopus.db.repositories import SecurityEventRepository
        self.security_scanner = SecurityScanner(
            self.runner, self.audit, SecurityEventRepository(self.db), self.accounts, self.firewall,
            sudo_available=lambda: self.sudo_available, thresholds=self.settings.thresholds, **overrides)
        return self.security_scanner

    def attach_reporting(self, **overrides) -> AuditReporter:
        scanner = lambda: self.security_scanner.last if self.security_scanner is not None else None  # noqa: E731
        overrides.setdefault("posture", scanner)
        self.reporting = AuditReporter(self.db, self.audit, self.settings.reports_dir, self.privileges.hostname,
                                       **overrides)
        return self.reporting

    def set_sudo_cached(self, cached: bool) -> None:
        with self._sudo_lock:
            self.privileges = replace(self.privileges, sudo_cached=cached)
        self.firewall.invalidate()
