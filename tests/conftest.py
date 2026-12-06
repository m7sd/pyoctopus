from __future__ import annotations

import datetime as dt
import logging
import os
import socket
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from pyoctopus.config import Settings
from pyoctopus.context import AppContext
from pyoctopus.core.preflight import PreflightCheck
from pyoctopus.core.privilege import PrivilegeStatus
from pyoctopus.core.results import CommandResult, Outcome
from pyoctopus.core.runner import _sudo_refused
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.db.repositories import SystemEventRepository
from pyoctopus.services.accounts import AccountReader
from pyoctopus.services.alerts import ThresholdAlerter, default_rules
from pyoctopus.services.audit import AuditService
from pyoctopus.services.firewall_status import UfwStatusReader
from pyoctopus.services.monitoring import ProcessTerminator, SystemMonitor
from pyoctopus.services.service_status import ServiceStatusReader
from tests.fakes import FakePsutil


@dataclass
class FakeRunner:
    """Records every call and returns scripted results instead of executing anything."""

    responses: dict[tuple[str, ...], CommandResult] = field(default_factory=dict)
    calls: list[tuple[tuple[str, ...], bool]] = field(default_factory=list)
    as_users: list[str | None] = field(default_factory=list)
    root: bool = False
    sudo_refresh_ok: bool = True
    # Stage 8.2: 'sudo -n -k -- true' answer (True: sudo will ask for a password) and the interactive runs.
    reauth_required: bool | None = True
    reauth_result: tuple[int | None, Outcome] = (0, Outcome.SUCCESS)
    interactive: list[tuple[str, ...]] = field(default_factory=list)
    on_reauth: object = None              # called with the argv after a successful interactive run
    # Set by AppContext, as on CommandRunner: called when a scripted privileged result is sudo's refusal.
    on_sudo_refused: object = None

    @property
    def is_root(self) -> bool:
        return self.root

    def script(self, argv: Sequence[str], *, stdout: str = "", stderr: str = "", returncode: int | None = 0,
               outcome: Outcome = Outcome.SUCCESS) -> None:
        self.responses[tuple(argv)] = CommandResult(tuple(argv), returncode, stdout, stderr, 1, outcome)

    def run(self, argv: Sequence[str], *, privileged: bool = False, timeout: float | None = None,
            input_text: str | None = None, as_user: str | None = None) -> CommandResult:
        key = tuple(argv)
        self.calls.append((key, privileged))
        self.as_users.append(as_user)
        if as_user is not None:
            privileged = True
            effective = ("sudo", "-n", "-u", as_user, "--", *key)
        else:
            effective = key if (self.root or not privileged) else ("sudo", "-n", "--", *key)
        scripted = self.responses.get(key)
        if scripted is None:
            return CommandResult(effective, 0, "", "", 1, Outcome.SUCCESS, privileged)
        if (privileged and not self.root and scripted.outcome is Outcome.DENIED
                and _sudo_refused(scripted.stderr)
                and self.on_sudo_refused is not None):
            self.on_sudo_refused()
        return CommandResult(effective, scripted.returncode, scripted.stdout, scripted.stderr,
                             scripted.duration_ms, scripted.outcome, privileged)

    def refresh_sudo_credentials(self) -> bool:
        return self.sudo_refresh_ok

    def sudo_requires_password(self) -> bool | None:
        return self.reauth_required

    def list_sudo_rules(self, user: str) -> CommandResult:
        """As CommandRunner.list_sudo_rules: checked by the same rule; answered from responses keyed
        ("sudo", "-l", "-U", USER); a credentials refusal calls on_sudo_refused."""
        from pyoctopus.core.command_rules import sudo_list
        sudo_list(["-l", "-U", user])
        key = ("sudo", "-l", "-U", user)
        self.calls.append((key, True))
        self.as_users.append(None)
        argv = ("sudo", "-n", "-l", "-U", user)
        scripted = self.responses.get(key)
        if scripted is None:
            return CommandResult(argv, 1, "", "", 1, Outcome.FAILURE, True)
        if (not self.root and scripted.outcome is Outcome.DENIED
                and _sudo_refused(scripted.stderr, credentials_only=True) and self.on_sudo_refused is not None):
            self.on_sudo_refused()
        return CommandResult(argv, scripted.returncode, scripted.stdout, scripted.stderr, scripted.duration_ms,
                             scripted.outcome, True)

    def run_reauthenticated(self, argv: Sequence[str]) -> CommandResult:
        from pyoctopus.core.command_rules import INTERACTIVE_RULES
        INTERACTIVE_RULES[argv[0]](list(argv[1:]))           # only the interactive shapes are answered
        self.interactive.append(tuple(argv))
        code, outcome = self.reauth_result
        if outcome is Outcome.SUCCESS and self.on_reauth is not None:
            self.on_reauth(tuple(argv))
        return CommandResult(("sudo", "-k", "--", *argv), code, "", "", 1, outcome, True)


ACCOUNT_COMMANDS = frozenset({"useradd", "usermod", "userdel", "gpasswd", "passwd", "chage", "chpasswd",
                              "adduser", "deluser", "groupadd", "groupdel", "groupmod", "sshd"})


@pytest.fixture(autouse=True)
def block_account_commands(request, monkeypatch):
    """Automated tests must never change (or even query) real accounts on the development host.

    What this covers: ``subprocess.run`` is replaced for the duration of each non-VM test, so an
    account command fails the test when it reaches it, run directly or behind sudo. That is the
    only process-starting call PyOctopus makes: CommandRunner uses it, and
    tests/unit/test_codebase_rules.py ensures no other source module starts processes.

    What it does not cover: other process APIs (subprocess.Popen, os.exec*, os.posix_spawn …)
    called directly from test code, and a CommandRunner created before this fixture ran (it keeps
    the real function). Ordinary tests use FakeRunner, so neither applies to them.
    VM-only tests (marker 'vm') are exempt; they run on the isolated VM.
    """
    if request.node.get_closest_marker("vm"):
        return
    import pyoctopus.core.runner as runner_module
    real_run = runner_module.subprocess.run

    from pyoctopus.core.command_rules import HELPER_SOURCE

    def guarded_run(argv, *args, **kwargs):
        if any(str(part).rsplit("/", 1)[-1] in ACCOUNT_COMMANDS for part in argv):
            raise AssertionError(f"Test tried to execute an account command on the host: {argv!r}")
        if HELPER_SOURCE in argv:
            raise AssertionError("Test tried to run the authorized_keys helper on the host.")
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(runner_module.subprocess, "run", guarded_run)


@pytest.fixture(autouse=True)
def block_real_ssh_directory(request, monkeypatch):
    """The key helper may only touch fake homes in tests: its own-home lookup fails outside VM tests."""
    if request.node.get_closest_marker("vm"):
        return
    from pyoctopus.core import ssh_key_helper

    def refuse():
        raise AssertionError("Test tried to use the real home directory (~/.ssh) of the account running pytest.")
    monkeypatch.setattr(ssh_key_helper, "own_home", refuse)


@pytest.fixture(autouse=True)
def reset_pyoctopus_logger():
    """setup_logging() reconfigures the 'pyoctopus' logger; undo it so tests stay independent."""
    yield
    root = logging.getLogger("pyoctopus")
    for handler in root.handlers:
        handler.close()
    root.handlers.clear()
    root.propagate = True
    root.setLevel(logging.NOTSET)


@pytest.fixture
def fake_runner() -> FakeRunner:
    return FakeRunner()


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(tmp_path / "test.db")
    migrate(database)
    yield database
    database.close()


@pytest.fixture
def audit(db: Database) -> AuditService:
    return AuditService(db, actor="tester")


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        state_dir=tmp_path / "state",
        db_path=tmp_path / "data" / "pyoctopus.db",
        log_path=tmp_path / "state" / "pyoctopus.log",
        reports_dir=tmp_path / "data" / "reports",
        refresh_interval=0.1,
    )


@pytest.fixture
def fake_ps() -> FakePsutil:
    return FakePsutil()


@pytest.fixture
def ufw_conf(tmp_path: Path) -> Path:
    path = tmp_path / "ufw.conf"
    path.write_text("# test copy of /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n")
    return path


# Fake local accounts. "tester" is the account running PyOctopus in app_context.
FAKE_PASSWD = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
tester:x:1000:1000:Test Admin,,,:/home/tester:/bin/bash
alice:x:1001:1001:Alice Smith:/home/alice:/bin/bash
bob:x:1002:1002::/home/bob:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
"""
FAKE_GROUP = """\
root:x:0:
adm:x:4:syslog,tester
sudo:x:27:tester,alice
shadow:x:42:
tester:x:1000:
alice:x:1001:
bob:x:1002:
developers:x:1010:alice,bob
docker:x:1011:bob
nogroup:x:65534:
"""


@pytest.fixture
def account_files(tmp_path: Path) -> dict[str, Path]:
    files = {}
    for name, text in (("passwd", FAKE_PASSWD), ("group", FAKE_GROUP),
                       ("login.defs", "UID_MIN 1000\nUID_MAX 60000\n"), ("shells", "/bin/sh\n/bin/bash\n"),
                       ("useradd", "# useradd defaults\nHOME=/home\n")):
        files[name] = tmp_path / f"fake-{name}"
        files[name].write_text(text)
    return files


@pytest.fixture
def account_reader(fake_runner: FakeRunner, account_files: dict[str, Path]) -> AccountReader:
    return AccountReader(fake_runner, passwd_path=account_files["passwd"], group_path=account_files["group"],
                         login_defs_path=account_files["login.defs"], shells_path=account_files["shells"],
                         useradd_defaults_path=account_files["useradd"])


@pytest.fixture
def useradd_sim(fake_runner: FakeRunner, account_files: dict[str, Path], tmp_path: Path) -> dict:
    """Make FakeRunner's 'useradd' change the fake account files the way the real tool would.

    state["mode"]: "ok" (user, group, home), "no_home" (succeeds but creates no home),
    "partial" (user and home, then fails updating the group file), "timeout" (user only, times out),
    "clean_fail" (exit 9, nothing created). Nothing touches the host: files live under tmp_path.
    """
    state = {"mode": "ok", "calls": 0}
    real_run = fake_runner.run

    def run(argv, *, privileged=False, timeout=None, input_text=None, as_user=None):
        if not argv or argv[0] != "useradd":
            return real_run(argv, privileged=privileged, timeout=timeout, input_text=input_text,
                            as_user=as_user)
        state["calls"] += 1
        fake_runner.calls.append((tuple(argv), privileged))
        name, shell, mode = argv[-1], argv[argv.index("--shell") + 1], state["mode"]
        uid = 3000 + state["calls"]
        comment = argv[argv.index("--comment") + 1] if "--comment" in argv else ""
        if mode in ("ok", "no_home", "partial", "timeout"):
            with account_files["passwd"].open("a") as f:
                f.write(f"{name}:x:{uid}:{uid}:{comment}:/home/{name}:{shell}\n")
        if mode in ("ok", "no_home"):
            with account_files["group"].open("a") as f:
                f.write(f"{name}:x:{uid}:\n")
        if mode in ("ok", "partial"):
            (tmp_path / "fake-root" / "home" / name).mkdir(parents=True)
        effective = ("sudo", "-n", "--", *argv)
        results = {
            "ok": (0, "", Outcome.SUCCESS), "no_home": (0, "", Outcome.SUCCESS),
            "partial": (10, "useradd: cannot update group file", Outcome.FAILURE),
            "timeout": (None, "Command timed out after 60 seconds", Outcome.TIMEOUT),
            "clean_fail": (9, f"useradd: user '{name}' already exists", Outcome.FAILURE),
        }
        code, err, outcome = results[mode]
        return CommandResult(effective, code, "", err, 5, outcome, privileged)

    fake_runner.run = run
    return state


@pytest.fixture
def account_sim(fake_runner: FakeRunner, account_files: dict[str, Path], tmp_path: Path) -> dict:
    """A stateful stand-in for passwd -S, chage -l, usermod, userdel, gpasswd, groupadd, groupdel and the
    interactive 'sudo -k -- passwd -- USER' (which makes the password usable, "P") on the FAKE account files.

    state["password"][name] is "P"/"L"/"NP" (default "P"); state["expires"][name] is a date string such
    as "Jan 02, 1970" (default never). state["fail"][command] = (returncode, stderr, Outcome) makes that
    command fail without changing anything. Homes live under tmp_path/fake-root.
    """
    state = {"password": {}, "expires": {}, "fail": {}, "calls": []}
    real_run = fake_runner.run
    root = tmp_path / "fake-root"

    def users():
        return [line.split(":")[0] for line in account_files["passwd"].read_text().splitlines() if line]

    def remove_lines(path, name):
        path.write_text("".join(line + "\n" for line in path.read_text().splitlines()
                                if line and line.split(":")[0] != name))

    def set_member(group, user, member):
        lines = []
        for line in account_files["group"].read_text().splitlines():
            fields = line.split(":")
            if len(fields) == 4 and fields[0] == group:
                members = [m for m in fields[3].split(",") if m and m != user] + ([user] if member else [])
                line = ":".join(fields[:3] + [",".join(members)])
            lines.append(line)
        account_files["group"].write_text("\n".join(lines) + "\n")

    def result(argv, privileged, code=0, out="", err="", outcome=Outcome.SUCCESS):
        effective = ("sudo", "-n", "--", *argv) if privileged else tuple(argv)
        return CommandResult(effective, code, out, err, 3, outcome, privileged)

    def run(argv, *, privileged=False, timeout=None, input_text=None, as_user=None):
        argv = list(argv)
        command = argv[0] if argv else ""
        if command not in ("passwd", "chage", "usermod", "userdel", "gpasswd", "groupadd", "groupdel"):
            return real_run(argv, privileged=privileged, timeout=timeout, input_text=input_text,
                            as_user=as_user)
        fake_runner.calls.append((tuple(argv), privileged))
        if command == "passwd":
            out = "".join(f"{n} {state['password'].get(n, 'P')} 01/01/2026 0 99999 7 -1\n" for n in users())
            return result(argv, privileged, out=out)
        if command == "chage":
            name = argv[-1]
            if name not in users():
                return result(argv, privileged, 1, err=f"chage: user '{name}' does not exist",
                              outcome=Outcome.FAILURE)
            return result(argv, privileged, out=f"Account expires\t: {state['expires'].get(name, 'never')}\n")
        state["calls"].append(tuple(argv))
        if command in state["fail"]:
            code, err, outcome = state["fail"][command]
            return result(argv, privileged, code, err=err, outcome=outcome)
        if command in ("groupadd", "groupdel"):
            from pyoctopus.core.command_rules import ARGUMENT_RULES
            ARGUMENT_RULES[command](argv[1:])                        # only allowed shapes are answered
            if command == "groupdel":
                remove_lines(account_files["group"], argv[-1])
                return result(argv, privileged)
            gids = [int(line.split(":")[2]) for line in account_files["group"].read_text().splitlines() if line]
            gid = max([g for g in gids if 1000 <= g <= 60000], default=999) + 1
            with account_files["group"].open("a") as f:
                f.write(f"{argv[-1]}:x:{gid}:\n")
            return result(argv, privileged)
        if command == "gpasswd":                                     # gpasswd --delete USER GROUP
            set_member(argv[3], argv[2], False)
            return result(argv, privileged)
        name = argv[-1]
        if command == "usermod":
            if argv[1:3] == ["--append", "--groups"]:
                set_member(argv[3], name, True)
            elif argv[1] == "--lock":
                state["password"][name] = "L"
            elif argv[1] == "--unlock":
                state["password"][name] = "P"
            elif argv[1:3] == ["--expiredate", "1"]:
                state["expires"][name] = "Jan 02, 1970"
            elif argv[1:3] == ["--expiredate", ""]:
                state["expires"].pop(name, None)
            return result(argv, privileged)
        remove_lines(account_files["passwd"], name)                 # userdel
        remove_lines(account_files["group"], name)
        if argv[1] == "--remove":
            import shutil
            shutil.rmtree(root / "home" / name, ignore_errors=True)
        return result(argv, privileged)

    def passwd_set(argv):
        state["calls"].append(("sudo", "-k", "--", *argv))
        state["password"][argv[-1]] = "P"

    fake_runner.run = run
    fake_runner.on_reauth = passwd_set
    (root / "home" / "bob").mkdir(parents=True, exist_ok=True)     # bob has a real (fake) home
    return state


# Real public keys (generated for these tests; the private halves were discarded) and their
# fingerprints as printed by OpenSSH's ssh-keygen -l.
ED25519_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhWXvnzfYwPgF2Djsl+vrzV/Hm6JcAzKxRoPlDrhcbP "
               "pyoctopus-test")
ED25519_FP = "SHA256:ivYpBwZL9DHc90CyENCxhwoUpX4RJS156WDMP+Sbw6U"
ECDSA_KEY = ("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBsd5tB0aBqnpzIKqiUSvz"
             "T9Qz/rsP6ZWqV83dPzZ7IDtIhdPhHSeGyYV+MovTwXmgtDHuhpJZ3BwvY1oLSwm+0= ec-test")
ECDSA_FP = "SHA256:OwQiZDGXIv1n8eus9hwXtDlXVuVXANYO27KbHj9EHXg"


@pytest.fixture
def ssh_sim(fake_runner: FakeRunner, tmp_path: Path) -> dict:
    """Run the REAL authorized_keys helper in-process against fake homes under tmp_path/fake-root/home.

    Calls arriving as 'python3 -I -S -c <helper> OP …' with as_user=USER run helper.run() with the home
    tmp_path/fake-root/home/USER (created 0755). 'sshd -T' answers with state["sshd"] (default: the
    standard AuthorizedKeysFile; None means sshd is not installed, "fail" that it exits with an error).
    Nothing touches the real ~/.ssh.
    """
    import json

    from pyoctopus.core import ssh_key_helper
    from pyoctopus.core.command_rules import HELPER_SOURCE
    state = {"sshd": "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n", "helper_calls": [],
             "fail": None}
    root = tmp_path / "fake-root" / "home"
    real_run = fake_runner.run

    def home(user):
        path = root / user
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o755)
        return path

    def run(argv, *, privileged=False, timeout=None, input_text=None, as_user=None):
        argv = list(argv)
        if argv and argv[0] == "sshd":
            fake_runner.calls.append((tuple(argv), privileged))
            if state["sshd"] is None:
                return CommandResult(tuple(argv), None, "", "Command not found: sshd", 0, Outcome.ERROR, privileged)
            if state["sshd"] == "fail":
                return CommandResult(("sudo", "-n", "--", *argv), 255, "", "sshd: no hostkeys available", 2,
                                     Outcome.FAILURE, privileged)
            return CommandResult(("sudo", "-n", "--", *argv), 0, state["sshd"], "", 2, Outcome.SUCCESS, privileged)
        if argv[:4] != ["python3", "-I", "-S", "-c"]:
            return real_run(argv, privileged=privileged, timeout=timeout, input_text=input_text, as_user=as_user)
        assert argv[4] == HELPER_SOURCE and as_user, "the helper must run with its exact source, as a user"
        fake_runner.calls.append((("python3", "<helper>", *argv[5:]), True))
        state["helper_calls"].append((as_user, argv[5], input_text))
        effective = ("sudo", "-n", "-u", as_user, "--", "python3", "<helper>", *argv[5:])
        if state["fail"]:
            code, err, outcome = state["fail"]
            return CommandResult(effective, code, "", err, 3, outcome, True)
        status, result = ssh_key_helper.run(argv[5], argv[6:], input_text or "", home=str(home(as_user)))
        return CommandResult(effective, status, json.dumps(result), "", 3,
                             Outcome.SUCCESS if status == 0 else Outcome.FAILURE, True)

    fake_runner.run = run
    state["home"] = home
    return state


def _unit(load="loaded", active="active", sub="running", file="enabled", desc="", can_start=True, can_stop=True,
          listed=True):
    return {"load": load, "active": active, "sub": sub, "file": file, "desc": desc, "can_start": can_start,
            "can_stop": can_stop, "listed": listed}


def default_units():
    return {
        "cron.service": _unit(desc="Regular background program processing daemon"),
        "ssh.service": _unit(desc="OpenBSD Secure Shell server"),
        "systemd-journald.service": _unit(file="static", desc="Journal Service"),
        "nginx.service": _unit(active="inactive", sub="dead", file="disabled", desc="A high performance web server"),
        "apache2.service": _unit(active="failed", sub="failed", desc="The Apache HTTP Server"),
        "getty@tty1.service": _unit(desc="Getty on tty1"),
        "oneshot.service": _unit(active="inactive", sub="dead", file="static", desc="One-shot job"),
        "locked.service": _unit(active="inactive", sub="dead", file="disabled", desc="Refuses manual start",
                                can_start=False),
        "masked.service": _unit(load="masked", active="inactive", sub="dead", file="masked", desc=""),
        "backup.service": _unit(active="inactive", sub="dead", file="disabled", desc="Nightly backup", listed=False),
        "getty@.service": _unit(file="enabled", listed=False),
    }


@pytest.fixture
def systemd_sim(fake_runner: FakeRunner) -> dict:
    """A stateful stand-in for systemctl. state["units"] maps unit -> properties; changes need privileged=True.

    state["fail"][action] = (returncode, stderr) makes that action fail without changing anything;
    state["no_effect"] = {actions} makes them report success but change nothing (for verification tests).
    Nothing reaches the real systemd.
    """
    state = {"units": default_units(), "fail": {}, "no_effect": set(), "changes": []}
    real_run = fake_runner.run

    def result(argv, out="", code=0, err="", outcome=Outcome.SUCCESS, privileged=False):
        effective = ("sudo", "-n", "--", *argv) if privileged else tuple(argv)
        return CommandResult(effective, code, out, err, 2, outcome, privileged)

    def run(argv, *, privileged=False, timeout=None, input_text=None, as_user=None):
        argv = list(argv)
        if not argv or argv[0] != "systemctl":
            return real_run(argv, privileged=privileged, timeout=timeout, input_text=input_text, as_user=as_user)
        from pyoctopus.core.command_rules import systemctl as rule
        rule(argv[1:])                                               # the sim only answers allowed shapes
        fake_runner.calls.append((tuple(argv), privileged))
        units = state["units"]
        verb = argv[1]
        if verb == "list-units":
            wanted = None if "--all" in argv else ("running", "failed")
            lines = []
            for name, u in units.items():
                if not u["listed"] or (wanted and u["sub"] not in wanted and u["active"] != "failed"):
                    continue
                marker = "● " if u["active"] == "failed" else ""
                lines.append(f"{marker}{name} {u['load']} {u['active']} {u['sub']} {u['desc']}".rstrip())
            return result(argv, "\n".join(lines) + "\n")
        if verb == "list-unit-files":
            lines = [f"{n} {u['file']} enabled" for n, u in units.items() if "@tty" not in n and u["file"]]
            return result(argv, "\n".join(lines) + "\n")
        unit = argv[-1]
        u = units.get(unit)
        if verb == "show":
            if u is None:
                return result(argv, f"Id={unit}\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                                    "UnitFileState=\nDescription=\nCanStart=no\nCanStop=yes\n")
            return result(argv, f"Id={unit}\nLoadState={u['load']}\nActiveState={u['active']}\nSubState={u['sub']}\n"
                                f"UnitFileState={u['file']}\nDescription={u['desc']}\n"
                                f"CanStart={'yes' if u['can_start'] else 'no'}\nCanStop={'yes' if u['can_stop'] else 'no'}\n"
                                f"FragmentPath=/usr/lib/systemd/system/{unit}\nMainPID={'1234' if u['active'] == 'active' else '0'}\n")
        if verb == "status":
            if u is None:
                return result(argv, "", 4, f"Unit {unit} could not be found.", Outcome.FAILURE)
            text = f"● {unit} - {u['desc']}\n     Loaded: {u['load']}\n     Active: {u['active']} ({u['sub']})\n"
            return result(argv, text, 0 if u["active"] == "active" else 3,
                          outcome=Outcome.SUCCESS if u["active"] == "active" else Outcome.FAILURE)
        assert privileged, f"systemctl {verb} must be run with sudo"
        state["changes"].append((verb, unit))
        if verb in state["fail"]:
            code, err = state["fail"][verb]
            return result(argv, "", code, err, Outcome.FAILURE, privileged=True)
        if verb not in state["no_effect"]:
            if verb in ("start", "restart"):
                u.update(active="active", sub="running")
            elif verb == "stop":
                u.update(active="inactive", sub="dead")
            elif verb == "enable":
                u["file"] = "enabled"
            elif verb == "disable":
                u["file"] = "disabled"
        return result(argv, "", privileged=True)

    fake_runner.run = run
    return state


@pytest.fixture
def ufw_sim(fake_runner: FakeRunner) -> dict:
    """A stateful stand-in for ufw (and 'sshd -T' for the SSH port). Changes need privileged=True.

    state["rules"]: logical rules {"action", "to", "source", "families"} in creation order; numbered output
    lists the IPv4 rows first, then IPv6, like ufw. state["active"]; state["sshd"]: "port 22\n" or None
    (not installed); state["fail"][verb] = (code, stderr) with verb in enable/disable/add/delete/prepend;
    state["no_effect"] = {verbs}. 'prepend deny from ADDRESS' puts the rule first among its family's rows,
    like ufw. Nothing reaches the real firewall.
    """
    def rule(action, to, source="Anywhere", families=("v4", "v6")):
        return {"action": action, "to": to, "source": source, "families": list(families)}
    state = {"active": True, "sshd": "port 22\n", "fail": {}, "no_effect": set(), "changes": [],
             "rules": [rule("ALLOW", "22/tcp"), rule("ALLOW", "80/tcp"),
                       rule("ALLOW", "3306/tcp", "10.0.0.0/8", ("v4",))]}
    real_run = fake_runner.run

    def rows():
        listed = []
        for family in ("v4", "v6"):
            for r in state["rules"]:
                if family in r["families"]:
                    suffix = " (v6)" if family == "v6" else ""
                    source = r["source"] + (" (v6)" if family == "v6" and r["source"] == "Anywhere" else "")
                    listed.append((r, family, r["to"] + suffix, source))
        return listed

    def result(argv, out="", code=0, err="", outcome=Outcome.SUCCESS, privileged=True):
        return CommandResult(("sudo", "-n", "--", *argv) if privileged else tuple(argv), code, out, err, 2,
                             outcome, privileged)

    def run(argv, *, privileged=False, timeout=None, input_text=None, as_user=None):
        argv = list(argv)
        if argv[:1] == ["sshd"] and "user=root,host=localhost,addr=127.0.0.1" in argv:
            fake_runner.calls.append((tuple(argv), privileged))
            if state["sshd"] is None:
                return CommandResult(tuple(argv), None, "", "Command not found: sshd", 0, Outcome.ERROR, privileged)
            return result(argv, state["sshd"])
        if argv[:1] != ["ufw"]:
            return real_run(argv, privileged=privileged, timeout=timeout, input_text=input_text, as_user=as_user)
        from pyoctopus.core.command_rules import ufw as rule_check
        rule_check(argv[1:])                                         # the sim only answers allowed shapes
        fake_runner.calls.append((tuple(argv), privileged))
        assert privileged, "ufw needs root"
        args = argv[1:]
        status = "active" if state["active"] else "inactive"
        if args == ["status"]:
            return result(argv, f"Status: {status}\n")
        if args == ["status", "numbered"]:
            if not state["active"]:
                return result(argv, "Status: inactive\n")
            lines = ["Status: active", "", "     To                         Action      From",
                     "     --                         ------      ----"]
            for n, (_r, _f, to, source) in enumerate(rows(), 1):
                lines.append(f"[{n:>2}] {to:<27}{_r['action'] + ' IN':<12}{source}")
            return result(argv, "\n".join(lines) + "\n")
        if args == ["show", "added"]:
            lines = ["Added user rules (see 'ufw status' for running firewall):"]
            for r in state["rules"]:
                port, _, proto = r["to"].partition("/")
                if r["to"] == "Anywhere":
                    lines.append(f"ufw {r['action'].lower()} from {r['source']}")
                elif r["source"] == "Anywhere":
                    lines.append(f"ufw {r['action'].lower()} {r['to']}")
                else:
                    lines.append(f"ufw {r['action'].lower()} from {r['source']} to any port {port} proto {proto}")
            return result(argv, "\n".join(lines if len(lines) > 1 else lines + ["(None)"]) + "\n")
        verb = {"--force": "enable" if args[-1] == "enable" else "delete", "disable": "disable",
                "prepend": "prepend"}.get(args[0], "add")
        state["changes"].append(tuple(args))
        if verb in state["fail"]:
            code, err = state["fail"][verb]
            return result(argv, "", code, err, Outcome.FAILURE)
        if verb in state["no_effect"]:
            return result(argv, "")
        if verb == "enable":
            state["active"] = True
            return result(argv, "Firewall is active and enabled on system startup\n")
        if verb == "disable":
            state["active"] = False
            return result(argv, "Firewall stopped and disabled on system startup\n")
        if verb == "prepend":                   # first of its family: rows() lists each family in list order
            state["rules"].insert(0, rule("DENY", "Anywhere", args[3], ("v6",) if ":" in args[3] else ("v4",)))
            return result(argv, "Rule inserted (v6)\n" if ":" in args[3] else "Rule inserted\n")
        if verb == "delete":
            r, family, _to, _src = rows()[int(args[2]) - 1]
            r["families"].remove(family)
            if not r["families"]:
                state["rules"].remove(r)
            return result(argv, "Rule deleted\n")
        if len(args) == 2:
            new = rule(args[0].upper(), args[1])
        else:
            source = args[2]
            new = rule(args[0].upper(), f"{args[6]}/{args[8]}", source, ("v6",) if ":" in source else ("v4",))
        state["rules"].append(new)
        return result(argv, "Rule added\nRule added (v6)\n")

    fake_runner.run = run
    return state


NSS_ONLY_ACCOUNTS = {"ldapuser"}      # pretend these exist in another NSS source (LDAP …)


@pytest.fixture
def app_context(settings: Settings, db: Database, audit: AuditService, fake_runner: FakeRunner,
                fake_ps: FakePsutil, ufw_conf: Path, account_reader: AccountReader, tmp_path: Path,
                security_root: Path) -> AppContext:
    privileges = PrivilegeStatus(user="tester", hostname="testhost", is_root=False,
                                 groups=frozenset({"sudo", "adm"}), sudo_cached=False)
    checks = [PreflightCheck("os", "ok", "Ubuntu 24.04 LTS")]
    system_events = SystemEventRepository(db)
    ctx = AppContext(
        settings, db, fake_runner, audit, system_events, privileges, checks,
        monitor=SystemMonitor(fake_runner, ps=fake_ps),
        firewall=UfwStatusReader(fake_runner, conf_path=ufw_conf),
        terminator=ProcessTerminator(fake_runner, audit, ps=fake_ps, own_pid=999, own_uid=1000,
                                     sleep=lambda s: None),
        alerter=ThresholdAlerter(system_events, default_rules(settings.thresholds)),
        services=ServiceStatusReader(fake_runner),
        accounts=account_reader,
    )
    # Fakes for the two host lookups: NSS, and whether a home directory exists (under tmp_path).
    ctx.attach_account_admin(frozenset({"tester"}), nss_exists=lambda name: name in NSS_ONLY_ACCOUNTS,
                             path_exists=lambda path: (tmp_path / "fake-root" / path.lstrip("/")).exists())
    ctx.attach_service_admin()
    defaults = tmp_path / "fake-default-ufw"
    defaults.write_text('DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="DROP"\n')
    # No SSH client by default, whatever the environment the tests run in (tests set it explicitly).
    ctx.attach_firewall_admin(defaults_path=defaults, ssh_clients=lambda: ())
    ctx.attach_security_scanner(root=security_root, owner_uid=os.getuid(), now=lambda: SECURITY_NOW)
    # Reports may only be written under this fake home and fake /tmp (and the reports directory).
    (tmp_path / "home").mkdir(exist_ok=True)
    (tmp_path / "tmp").mkdir(exist_ok=True)
    ctx.attach_reporting(home=tmp_path / "home", temp_dirs=(tmp_path / "tmp",), now=lambda: SECURITY_NOW)
    return ctx


# ---- Security (Stage 7.1): a fake host tree for SecurityScanner(root=...). Nothing under the real / is read.
SECURITY_NOW = dt.datetime(2026, 11, 18, 12, 0, 0, tzinfo=dt.timezone.utc)


def _log_time(minutes_ago: float) -> str:
    return (SECURITY_NOW - dt.timedelta(minutes=minutes_ago)).isoformat(timespec="microseconds")


FAKE_AUTH_LOG = "\n".join([
    # 203.0.113.9: six failures in five minutes (a brute-force burst at the default 5-in-10-min threshold)
    *(f"{_log_time(60 - i)} testhost sshd[{100 + i}]: Failed password for invalid user admin from 203.0.113.9 "
      f"port {40000 + i} ssh2" for i in range(6)),
    # 198.51.100.7: two failures, below the threshold
    f"{_log_time(30)} testhost sshd[200]: Failed password for root from 198.51.100.7 port 50000 ssh2",
    f"{_log_time(29)} testhost sshd[201]: Invalid user oracle from 198.51.100.7 port 50001",
    # an ordinary successful login, and noise that must be ignored
    f"{_log_time(10)} testhost sshd[300]: Accepted publickey for tester from 192.0.2.10 port 51000 ssh2",
    f"{_log_time(5)} testhost sudo:   tester : TTY=pts/0 ; PWD=/home/tester ; USER=root ; COMMAND=/usr/bin/true",
    f"{_log_time(60 * 30)} testhost sshd[90]: Failed password for root from 203.0.113.50 port 1 ssh2",  # too old
]) + "\n"
FAKE_PROC_TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1
   2: 00000000:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 3 1
   3: 0A00020F:0016 0A000202:C350 01 00000000:00000000 00:00000000 00000000     0        0 4 1
"""
FAKE_PROC_TCP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000
"""
FAKE_PROC_UDP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5 2 0 0
"""


def make_security_root(root: Path, **overrides: str | None) -> Path:
    """Writes a fake host tree; ``overrides`` maps a relative path to new content (None: leave it out)."""
    files: dict[str, tuple[str, int]] = {
        "etc/ssh/sshd_config": ("Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPermitRootLogin yes\n"
                                "PasswordAuthentication yes\nX11Forwarding yes\n"
                                "Match User backup\n    PermitRootLogin no\n", 0o644),
        "etc/ssh/sshd_config.d/50-cloud-init.conf": ("PasswordAuthentication no\n", 0o644),
        "etc/default/ufw": ('DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n', 0o644),
        "etc/passwd": (FAKE_PASSWD, 0o644),
        "etc/shadow": ("root:*:19000:0:99999:7:::\n", 0o640),
        "proc/net/tcp": (FAKE_PROC_TCP, 0o444),
        "proc/net/tcp6": (FAKE_PROC_TCP6, 0o444),
        "proc/net/udp": (FAKE_PROC_UDP, 0o444),
        "proc/net/udp6": ("  sl  local_address remote_address st\n", 0o444),
        "proc/sys/kernel/randomize_va_space": ("2\n", 0o444),
        "proc/sys/net/ipv4/ip_forward": ("1\n", 0o444),
        "proc/sys/net/ipv4/conf/all/accept_redirects": ("0\n", 0o444),
        "proc/sys/fs/protected_symlinks": ("1\n", 0o444),
        "proc/sys/fs/protected_hardlinks": ("1\n", 0o444),
        "sys/module/apparmor/parameters/enabled": ("Y\n", 0o444),
        "var/log/auth.log": (FAKE_AUTH_LOG, 0o640),
    }
    for relative, text in overrides.items():
        if text is None:
            files.pop(relative, None)
        else:
            files[relative] = (text, files.get(relative, ("", 0o644))[1])
    for relative, (text, mode) in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.chmod(0o600)                   # rewriting a read-only /proc stand-in
        path.write_text(text)
        path.chmod(mode)
    return root


@pytest.fixture
def security_root(tmp_path: Path) -> Path:
    return make_security_root(tmp_path / "fake-host")


def _on_approved_vm() -> bool:
    allowed = {h.strip() for h in os.environ.get("PYOCTOPUS_VM_HOSTNAMES", "").split(",") if h.strip()}
    return os.environ.get("PYOCTOPUS_VM_TESTS") == "1" and socket.gethostname() in allowed


def pytest_collection_modifyitems(config, items):
    if _on_approved_vm():
        return
    skip = pytest.mark.skip(reason="VM-only test: set PYOCTOPUS_VM_TESTS=1 and PYOCTOPUS_VM_HOSTNAMES=<vm hostname>")
    for item in items:
        if "vm" in item.keywords:
            item.add_marker(skip)
