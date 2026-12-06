"""Argument rules for the account commands. Nothing here executes a command."""

import pytest

from pyoctopus.core.command_rules import ARGUMENT_RULES
from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.runner import DEFAULT_ALLOWED_COMMANDS, CommandRunner

ALLOWED = [
    ["useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--", "alice"],
    ["useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--comment", "Alice Smith", "--", "alice"],
    ["usermod", "--comment", "Alice B. Smith", "--", "alice"],
    ["usermod", "--comment", "", "--", "alice"],
    ["usermod", "--shell", "/usr/sbin/nologin", "--", "alice"],
    ["usermod", "--lock", "--", "alice"],
    ["usermod", "--unlock", "--", "alice"],
    ["usermod", "--expiredate", "1", "--", "alice"],
    ["usermod", "--expiredate", "", "--", "alice"],
    ["usermod", "--append", "--groups", "developers", "--", "alice"],
    ["usermod", "--append", "--groups", "sudo", "--", "alice"],
    ["userdel", "--", "alice"],
    ["userdel", "--remove", "--", "alice"],
    ["gpasswd", "--delete", "alice", "developers"],
    ["passwd", "--status", "--all"],
    ["chage", "--list", "--", "alice"],
]

REFUSED = [
    # userdel: only "-- USER" or "--remove -- USER"; never forced, never the short -r
    ["userdel", "-r", "alice"], ["userdel", "-r", "--", "alice"], ["userdel", "-f", "--", "alice"],
    ["userdel", "--remove", "alice"], ["userdel", "--remove", "--force", "--", "alice"],
    ["userdel", "--force", "--remove", "--", "alice"], ["userdel", "--remove", "--", "root"],
    ["usermod", "--lock", "--expiredate", "1", "--", "alice"],          # Stage 4.1 shape, retired in 4.4
    ["usermod", "--expiredate", "0", "--", "alice"], ["usermod", "--expiredate", "-1", "--", "alice"],
    ["userdel", "alice"], ["userdel", "--", "alice", "bob"], ["userdel", "--", "root"],
    # usermod: -G without --append would replace all groups; one group only; no other options
    ["usermod", "--groups", "developers", "--", "alice"], ["usermod", "-G", "developers", "alice"],
    ["usermod", "--append", "--groups", "developers,audio", "--", "alice"],
    ["usermod", "--append", "--groups", "shadow", "--", "alice"],
    ["usermod", "--append", "--groups", "root", "--", "alice"],
    ["usermod", "--append", "--groups", "disk", "--", "alice"],
    ["usermod", "--append", "--groups", "kmem", "--", "alice"],
    ["usermod", "--lock", "alice"], ["usermod", "--lock", "--", "root"],
    ["usermod", "--expiredate", "2099-01-01", "--", "alice"],
    ["usermod", "--unlock", "--expiredate", "", "--", "alice"],
    ["usermod", "--login", "bob", "--", "alice"], ["usermod", "--uid", "0", "--", "alice"],
    ["usermod", "--home", "/root", "--", "alice"], ["usermod", "--password", "x", "--", "alice"],
    ["usermod", "--comment", "a:b", "--", "alice"], ["usermod", "--comment", "a,b", "--", "alice"],
    ["usermod", "--comment", "bad\x1b]0;x\x07", "--", "alice"], ["usermod", "--comment", "x" * 65, "--", "alice"],
    ["usermod", "--shell", "bash", "--", "alice"], ["usermod", "--shell", "/bin/../tmp/sh", "--", "alice"],
    ["usermod", "--shell", "/bin/sh x", "--", "alice"],
    ["usermod", "--comment", "x", "--", "-oalice"], ["usermod", "--comment", "x", "--", "../alice"],
    ["usermod"], ["usermod", "--", "alice"],
    # useradd: fixed order and options
    ["useradd", "alice"], ["useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "alice"],
    ["useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--uid", "0", "--", "alice"],
    ["useradd", "--user-group", "--create-home", "--shell", "/bin/bash", "--", "alice"],
    ["useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--comment", "--", "alice"],
    ["useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--", "Alice"],
    # gpasswd: delete only
    ["gpasswd", "--add", "alice", "developers"], ["gpasswd", "--delete", "alice", "shadow"],
    ["gpasswd", "-d", "alice", "developers"], ["gpasswd", "--delete", "alice"],
    ["gpasswd", "--delete", "root", "developers"],
    # passwd / chage: read-only shapes only
    ["passwd"], ["passwd", "alice"], ["passwd", "--lock", "alice"], ["passwd", "--stdin", "alice"],
    ["passwd", "--status", "alice"], ["chage", "-l", "alice"], ["chage", "--expiredate", "1", "--", "alice"],
    ["chage", "--list", "--", "a b"],
]


def check(argv):
    ARGUMENT_RULES[argv[0]](argv[1:])


@pytest.mark.parametrize("argv", ALLOWED, ids=lambda a: " ".join(a))
def test_allowed_shapes(argv):
    check(argv)


@pytest.mark.parametrize("argv", REFUSED, ids=lambda a: " ".join(a)[:60])
def test_refused_shapes(argv):
    with pytest.raises(CommandNotAllowed):
        check(argv)


def make_runner(calls):
    def record(argv, **kwargs):
        calls.append(argv)
        raise AssertionError("must not execute")
    return CommandRunner(euid=1000, which=lambda name, path=None: f"/usr/sbin/{name}", run_process=record)


def test_runner_applies_the_rules_before_starting_anything():
    calls = []
    runner = make_runner(calls)
    with pytest.raises(CommandNotAllowed):
        runner.run(["userdel", "-r", "alice"], privileged=True)
    assert calls == []


def test_runner_builds_sudo_argv_for_an_allowed_shape():
    runner = CommandRunner(euid=1000)
    assert runner.build_argv(["usermod", "--lock", "--", "alice"], privileged=True) == \
        ["sudo", "-n", "--", "usermod", "--lock", "--", "alice"]


def test_existing_commands_keep_their_behaviour():
    runner = CommandRunner(euid=1000)
    assert runner.build_argv(["kill", "-s", "TERM", "42"], privileged=True)[-4:] == ["kill", "-s", "TERM", "42"]
    assert runner.build_argv(["ufw", "status"], privileged=True)[-2:] == ["ufw", "status"]


def test_custom_runner_configuration_cannot_weaken_the_rules():
    """Regression (Stage 4.2 review): a permissive replacement rule used to be accepted."""
    runner = CommandRunner(["userdel", "usermod"], euid=1000)        # custom allowlist
    with pytest.raises(CommandNotAllowed):
        runner.build_argv(["userdel", "--force", "--", "carol"], privileged=True)
    with pytest.raises(TypeError):
        CommandRunner(["userdel"], argument_rules={"userdel": lambda args: None})
    assert set(ARGUMENT_RULES) <= DEFAULT_ALLOWED_COMMANDS


# ---- ufw (Stage 6.1)

from pyoctopus.core.command_rules import ufw  # noqa: E402

UFW_ALLOWED = [
    ["status"], ["status", "verbose"], ["status", "numbered"], ["app", "list"], ["--version"], ["show", "added"],
    ["--force", "enable"], ["disable"], ["--force", "delete", "3"], ["--force", "delete", "9999"],
    ["allow", "22/tcp"], ["deny", "53/udp"], ["limit", "22/tcp"],
    ["allow", "from", "10.0.0.0/8", "to", "any", "port", "22", "proto", "tcp"],
    ["deny", "from", "203.0.113.7", "to", "any", "port", "80", "proto", "tcp"],
    ["limit", "from", "2001:db8::/32", "to", "any", "port", "22", "proto", "tcp"],
]
UFW_REFUSED = [
    ["reset"], ["--force", "reset"], ["default", "allow"], ["default", "deny", "incoming"], ["route", "allow", "80"],
    ["logging", "off"], ["enable"], ["--force", "disable"], ["reload"], ["insert", "1", "allow", "22/tcp"],
    ["delete", "3"], ["--force", "delete", "0"], ["--force", "delete", "10000"], ["--force", "delete", "03"],
    ["--force", "delete", "allow", "22/tcp"], ["allow", "22"], ["allow", "OpenSSH"], ["allow", "22/tcp;id"],
    ["allow", "0/tcp"], ["allow", "65536/tcp"], ["allow", "022/tcp"], ["allow", "22/icmp"], ["allow", "22/TCP"],
    ["reject", "22/tcp"], ["Allow", "22/tcp"], ["allow", "in", "22/tcp"], ["allow", "22/tcp", "comment", "x"],
    ["allow", "from", "10.0.0.5/8", "to", "any", "port", "22", "proto", "tcp"],     # not canonical (10.0.0.0/8)
    ["allow", "from", "0.0.0.0/0", "to", "any", "port", "22", "proto", "tcp"],
    ["allow", "from", "any", "to", "any", "port", "22", "proto", "tcp"],
    ["allow", "from", "10.0.0.0/8", "to", "10.0.0.1", "port", "22", "proto", "tcp"],
    ["allow", "from", "10.0.0.0/8", "to", "any", "port", "22:25", "proto", "tcp"],
    ["allow", "from", "10.0.0.0/8", "to", "any", "app", "OpenSSH"], ["app", "info", "OpenSSH"],
    ["status", "verbose", "numbered"], ["--dry-run", "allow", "22/tcp"], [],
]


@pytest.mark.parametrize("args", UFW_ALLOWED, ids=lambda a: " ".join(a)[:50])
def test_allowed_ufw_shapes(args):
    ufw(args)


@pytest.mark.parametrize("args", UFW_REFUSED, ids=lambda a: " ".join(a)[:50] or "empty")
def test_refused_ufw_shapes(args):
    with pytest.raises(CommandNotAllowed):
        ufw(args)


def test_runner_keeps_the_dashboards_ufw_status():
    runner = CommandRunner(euid=1000)
    assert runner.build_argv(["ufw", "status"], True) == ["sudo", "-n", "--", "ufw", "status"]
    with pytest.raises(CommandNotAllowed):
        runner.build_argv(["ufw", "reset"], True)


# ---- journalctl (Stage 7.1): one read-only shape, the SSH units' journal of the last 24 hours

from pyoctopus.core.command_rules import JOURNALCTL_SSH, journalctl  # noqa: E402

JOURNALCTL_REFUSED = [
    [], ["--vacuum-time=1s"], ["--vacuum-size=1K"], ["--rotate"], ["--flush"], ["--sync"], ["--relinquish-var"],
    ["--setup-keys"], ["--update-catalog"], ["-f"], ["--unit=ssh.service"], [*JOURNALCTL_SSH, "--follow"],
    [*JOURNALCTL_SSH[:-1]], ["--unit=sshd.service", "--unit=ssh.service", *JOURNALCTL_SSH[2:]],
    ["--unit=cron.service", "--unit=sshd.service", *JOURNALCTL_SSH[2:]], ["--directory=/tmp", *JOURNALCTL_SSH],
    ["--output=export", *JOURNALCTL_SSH],
]


def test_the_journalctl_shape_is_read_only():
    journalctl(list(JOURNALCTL_SSH))
    assert set(JOURNALCTL_SSH) == {"--unit=ssh.service", "--unit=sshd.service", "--since=-24h",
                                   "--output=short-iso", "--no-pager", "--quiet"}


@pytest.mark.parametrize("args", JOURNALCTL_REFUSED, ids=lambda a: " ".join(a)[:50] or "empty")
def test_refused_journalctl_shapes(args):
    with pytest.raises(CommandNotAllowed):
        journalctl(args)


def test_runner_refuses_journal_maintenance_before_starting_anything():
    calls = []
    runner = make_runner(calls)
    assert runner.build_argv(["journalctl", *JOURNALCTL_SSH], True) == ["sudo", "-n", "--", "journalctl",
                                                                        *JOURNALCTL_SSH]
    for argv in (["journalctl", "--vacuum-time=1s"], ["journalctl", "--rotate"]):
        with pytest.raises(CommandNotAllowed):
            runner.run(argv, privileged=True)
    assert calls == []


# ---- ufw prepend deny from ADDRESS (Stage 7.2): block one host, first among its family's rules

UFW_BLOCK_ALLOWED = [["prepend", "deny", "from", "203.0.113.9"], ["prepend", "deny", "from", "2001:db8::7"],
                     ["prepend", "deny", "from", "10.1.2.3"]]
UFW_BLOCK_REFUSED = [
    ["insert", "1", "deny", "from", "203.0.113.9"], ["insert", "0", "deny", "from", "203.0.113.9"],
    ["insert", "2", "deny", "from", "203.0.113.9"], ["deny", "from", "203.0.113.9"],
    ["prepend", "allow", "from", "203.0.113.9"], ["prepend", "limit", "from", "203.0.113.9"],
    ["prepend", "reject", "from", "203.0.113.9"], ["prepend", "deny", "203.0.113.9"],
    ["prepend", "deny", "from", "203.0.113.0/24"], ["prepend", "deny", "from", "203.0.113.9/32"],
    ["prepend", "deny", "from", "0.0.0.0/0"], ["prepend", "deny", "from", "::/0"],
    ["prepend", "deny", "from", "any"], ["prepend", "deny", "from", "0.0.0.0"], ["prepend", "deny", "from", "::"],
    ["prepend", "deny", "from", "127.0.0.1"], ["prepend", "deny", "from", "::1"],
    ["prepend", "deny", "from", "2001:DB8::7"], ["prepend", "deny", "from", "2001:db8:0::7"],
    ["prepend", "deny", "from", " 203.0.113.9"], ["prepend", "deny", "from", "::ffff:203.0.113.9"],
    ["prepend", "deny", "from", "203.0.113.9", "to", "any", "port", "22"],
    ["prepend", "deny", "from", "203.0.113.9", "to", "any"], ["prepend", "deny", "in", "from", "203.0.113.9"],
    ["prepend", "deny", "from", "203.0.113.9;reboot"], ["prepend", "deny", "from", "-v"],
    ["prepend", "deny", "from"], ["prepend"], ["--dry-run", "prepend", "deny", "from", "203.0.113.9"],
]


@pytest.mark.parametrize("args", UFW_BLOCK_ALLOWED, ids=lambda a: " ".join(a))
def test_allowed_ufw_block_shapes(args):
    ufw(args)


@pytest.mark.parametrize("args", UFW_BLOCK_REFUSED, ids=lambda a: " ".join(a)[:50])
def test_refused_ufw_block_shapes(args):
    with pytest.raises(CommandNotAllowed):
        ufw(args)


def test_runner_refuses_a_bad_block_before_starting_anything():
    calls = []
    runner = make_runner(calls)
    assert runner.build_argv(["ufw", "prepend", "deny", "from", "203.0.113.9"], True) == [
        "sudo", "-n", "--", "ufw", "prepend", "deny", "from", "203.0.113.9"]
    for address in ("127.0.0.1", "0.0.0.0/0", "10.0.0.0/8"):
        with pytest.raises(CommandNotAllowed):
            runner.run(["ufw", "prepend", "deny", "from", address], privileged=True)
    assert calls == []


# ---- Stage 8.2: groupadd / groupdel, and the interactive-only passwd shape

from pyoctopus.core.command_rules import (  # noqa: E402
    INTERACTIVE_RULES,
    PROTECTED_GROUP_NAMES,
    groupadd,
    groupdel,
)


@pytest.mark.parametrize("rule", [groupadd, groupdel])
def test_group_commands_accept_one_plain_group(rule):
    rule(["--", "developers"])
    rule(["--", "web_team-2"])


@pytest.mark.parametrize("args", [
    [], ["developers"], ["--", "Developers"], ["--", "-f"], ["--", "dev elopers"], ["--", "../etc"],
    ["--", "developers", "extra"], ["-g", "1500", "--", "developers"], ["-r", "--", "developers"],
    ["-f", "--", "developers"], ["--force", "--", "developers"], ["-o", "--", "developers"],
    ["--", "sudo"], ["--", "root"], ["--", "adm"], ["--", "docker"], ["--", "shadow"], ["--", "users"],
    ["--", "x" * 33], ["--", ""],
])
@pytest.mark.parametrize("rule", [groupadd, groupdel])
def test_group_commands_refuse_everything_else(rule, args):
    with pytest.raises(CommandNotAllowed):
        rule(args)


def test_protected_group_names_include_the_root_equivalent_ones():
    assert {"root", "shadow", "disk", "kmem", "sudo", "admin", "adm"} <= PROTECTED_GROUP_NAMES


def test_password_setting_is_interactive_only():
    INTERACTIVE_RULES["passwd"](["--", "alice"])
    for args in (["--", "root"], ["alice"], ["--stdin", "alice"], ["-d", "--", "alice"], ["--", "alice", "x"]):
        with pytest.raises(CommandNotAllowed):
            INTERACTIVE_RULES["passwd"](args)
    with pytest.raises(CommandNotAllowed):
        ARGUMENT_RULES["passwd"](["--", "alice"])                    # not through a normal, captured run
    assert set(INTERACTIVE_RULES) == {"passwd"}
