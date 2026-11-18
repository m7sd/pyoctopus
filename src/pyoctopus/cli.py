"""Command-line entry point: settings, logging, database, preflight, then the TUI."""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path

from pyoctopus import __version__
from pyoctopus.config import Settings
from pyoctopus.context import AppContext
from pyoctopus.core.errors import PyOctopusError
from pyoctopus.core.logging_setup import setup_logging
from pyoctopus.core.preflight import run_preflight
from pyoctopus.core.privilege import detect_privileges, invoking_user, session_accounts
from pyoctopus.core.runner import CommandRunner, Runner
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.db.repositories import SystemEventRepository
from pyoctopus.services.accounts import AccountReader
from pyoctopus.services.alerts import ThresholdAlerter, default_rules
from pyoctopus.services.audit import AuditService
from pyoctopus.services.firewall_status import UfwStatusReader
from pyoctopus.services.monitoring import ProcessTerminator, SystemMonitor
from pyoctopus.services.service_status import ServiceStatusReader

log = logging.getLogger("pyoctopus.cli")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="pyoctopus", description=__doc__)
    parser.add_argument("--db", type=Path, help="SQLite database path (default: ~/.local/share/pyoctopus/pyoctopus.db)")
    parser.add_argument("--debug", action="store_true", help="verbose diagnostic log")
    parser.add_argument("--preflight", action="store_true", help="run environment checks, print them and exit")
    parser.add_argument("--version", action="version", version=f"PyOctopus {__version__}")
    return parser.parse_args(argv)


def build_context(settings: Settings, runner: Runner | None = None, which=shutil.which) -> AppContext:
    db = Database(settings.db_path)
    migrate(db)
    runner = runner or CommandRunner(default_timeout=settings.command_timeout,
                                     privileged_timeout=settings.privileged_timeout)
    audit = AuditService(db, actor=invoking_user())
    system_events = SystemEventRepository(db)

    if runner.is_root:
        sudo_cached = True
    else:
        with audit.record(module="system", action="session.sudo_check", command=["true"],
                          privileged=True) as entry:
            result = runner.run(["true"], privileged=True, timeout=10)
            entry.finish(result)
        sudo_cached = result.ok
    privileges = detect_privileges(runner, sudo_cached=sudo_cached)
    checks = run_preflight(runner, privileges, which)

    for check in checks:
        if check.status != "ok":
            system_events.add(event_type="preflight", severity=check.status, message=check.message,
                              metrics={"check": check.name})
    ctx = AppContext(
        settings, db, runner, audit, system_events, privileges, checks,
        monitor=SystemMonitor(runner),
        firewall=UfwStatusReader(runner),
        terminator=ProcessTerminator(runner, audit),
        alerter=ThresholdAlerter(system_events, default_rules(settings.thresholds)),
        services=ServiceStatusReader(runner),
        accounts=AccountReader(runner),
    )
    ctx.attach_account_admin(session_accounts())
    ctx.attach_service_admin()
    ctx.attach_firewall_admin()
    ctx.attach_security_scanner()
    ctx.attach_reporting()
    return ctx


def print_preflight(ctx: AppContext) -> int:
    symbols = {"ok": "OK  ", "warning": "WARN", "error": "FAIL"}
    for check in ctx.preflight:
        print(f"[{symbols[check.status]}] {check.name}: {check.message}")
    return 1 if any(c.status == "error" for c in ctx.preflight) else 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    settings = Settings.from_environment(db_path=args.db, debug=args.debug)
    setup_logging(settings.log_path, settings.debug)
    try:
        ctx = build_context(settings)
    except PyOctopusError as exc:
        log.exception("Start-up failed")
        print(f"PyOctopus could not start: {exc}", file=sys.stderr)
        return 2

    try:
        if args.preflight:
            return print_preflight(ctx)
        from pyoctopus.app import PyOctopusApp

        ctx.system_events.add(event_type="app_start", severity="info",
                              message=f"PyOctopus {__version__} started by {ctx.privileges.user}")
        app = PyOctopusApp(ctx)
        try:
            app.run()
        except Exception:
            log.exception("PyOctopus crashed outside the Textual event loop")
            return _report_crash(ctx, settings, "Crashed outside the Textual event loop")
        # Textual handles exceptions raised inside the app itself and exits normally
        # with return_code 1, so the crash must be detected from the return code.
        if app.return_code:
            log.error("PyOctopus exited with return code %s", app.return_code)
            return _report_crash(ctx, settings, f"Exited with return code {app.return_code}")
        ctx.system_events.add(event_type="app_stop", severity="info", message="PyOctopus exited")
        return 0
    finally:
        ctx.db.close()


def _report_crash(ctx: AppContext, settings: Settings, message: str) -> int:
    try:
        ctx.system_events.add(event_type="app_crash", severity="error", message=message)
    except PyOctopusError:
        log.exception("Could not record the crash in the database")
    print(f"PyOctopus stopped because of an unexpected error. Details: {settings.log_path}", file=sys.stderr)
    return 1
