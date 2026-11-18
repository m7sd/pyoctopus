"""Shared services handed to the UI: one database, one runner, one audit trail."""

from __future__ import annotations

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
from pyoctopus.services.reporting import AuditReporter
from pyoctopus.services.security_audit import SecurityScanner
from pyoctopus.services.service_admin import ServiceAdmin
from pyoctopus.services.service_status import ServiceStatusReader
from pyoctopus.services.user_admin import AccountAdmin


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

    @property
    def sudo_available(self) -> bool:
        return self.privileges.is_root or self.privileges.sudo_cached

    def attach_account_admin(self, session_users: frozenset[str], **overrides) -> AccountAdmin:
        from pyoctopus.db.repositories import UserActivityRepository
        from pyoctopus.services.account_policy import ProtectionPolicy
        from pyoctopus.services.user_admin import logged_in_users
        self.account_admin = AccountAdmin(
            self.runner, self.audit, UserActivityRepository(self.db), self.accounts,
            ProtectionPolicy(session_users), sudo_available=lambda: self.sudo_available,
            logged_in=lambda: logged_in_users(self.monitor), **overrides)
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
        self.privileges = replace(self.privileges, sudo_cached=cached)
        self.firewall.invalidate()
