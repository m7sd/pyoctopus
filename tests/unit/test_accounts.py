"""AccountReader: parsing local account files and the sudo-only reads. Uses temporary files and FakeRunner."""

import datetime as dt

import pytest

from pyoctopus.core.results import Outcome
from pyoctopus.services.accounts import (
    AccountReader,
    UidRange,
    parse_chage_expiry,
    parse_group,
    parse_login_defs,
    parse_passwd,
    parse_passwd_status,
    parse_shells,
    parse_useradd_home,
)

PASSWD = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
alice:x:1000:1000:Alice Smith,,,:/home/alice:/bin/bash
bob:x:1001:1001::/home/bob:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
"""
GROUP = """\
root:x:0:
adm:x:4:syslog,alice
sudo:x:27:alice
alice:x:1000:
bob:x:1001:
developers:x:1002:alice,bob
nogroup:x:65534:
"""
LOGIN_DEFS = "# comment\nUID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\nSYS_UID_MAX 999\n"
SHELLS = "# /etc/shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/bash\n"


@pytest.fixture
def files(tmp_path):
    paths = {}
    for name, text in (("passwd", PASSWD), ("group", GROUP), ("login.defs", LOGIN_DEFS), ("shells", SHELLS)):
        paths[name] = tmp_path / name
        paths[name].write_text(text)
    return paths


def reader(files, runner, **kwargs):
    return AccountReader(runner, passwd_path=files["passwd"], group_path=files["group"],
                         login_defs_path=files["login.defs"], shells_path=files["shells"], **kwargs)


# ---- pure parsers

def test_parse_passwd():
    users, skipped = parse_passwd(PASSWD)
    assert skipped == 0
    alice = next(u for u in users if u.name == "alice")
    assert (alice.uid, alice.gid, alice.comment, alice.home, alice.shell) == \
        (1000, 1000, "Alice Smith,,,", "/home/alice", "/bin/bash")


def test_parse_passwd_skips_malformed_nis_and_duplicate_lines():
    text = ("alice:x:1000:1000::/home/alice:/bin/bash\n"
            "too:few:fields\n"
            "baduid:x:abc:1000::/home/b:/bin/sh\n"
            "fullwidth:x:\uff11\uff10\uff10\uff10:1000::/home/f:/bin/sh\n"   # non-ASCII digits
            "+nisuser::::::\n"
            "-excluded::::::\n"
            "alice:x:2000:2000::/home/evil:/bin/sh\n"                         # duplicate: first wins
            ":x:1:1::/:/bin/sh\n"
            "# comment\n\n")
    users, skipped = parse_passwd(text)
    assert [u.name for u in users] == ["alice"] and users[0].uid == 1000
    assert skipped == 7


def test_parse_group():
    groups, skipped = parse_group(GROUP + "broken:x\nbadgid:x:x1:\n")
    assert skipped == 2
    assert next(g for g in groups if g.name == "developers").members == ("alice", "bob")
    assert next(g for g in groups if g.name == "alice").members == ()


def test_parse_login_defs():
    assert parse_login_defs(LOGIN_DEFS) == (UidRange(1000, 60000), [])
    assert parse_login_defs("") == (UidRange(1000, 60000), [])
    rng, notes = parse_login_defs("UID_MIN 500\nUID_MAX abc\n")
    assert rng == UidRange(500, 60000) and "invalid UID_MAX" in notes[0]
    rng, notes = parse_login_defs("UID_MIN 70000\nUID_MAX 60000\n")
    assert rng == UidRange() and "Inconsistent" in notes[0]
    assert parse_login_defs("UID_MIN 0\n")[0] == UidRange()


def test_parse_shells():
    assert parse_shells(SHELLS) == ("/bin/sh", "/bin/bash", "/usr/bin/bash")


def test_parse_passwd_status():
    text = ("root L 01/01/2025 0 99999 7 -1\n"
            "alice P 10/20/2026 0 99999 7 -1\n"
            "bob NP 10/20/2026 0 99999 7 -1\n"
            "odd X\n"
            "short\n")
    states = parse_passwd_status(text)
    assert {n: s.state for n, s in states.items()} == {"root": "L", "alice": "P", "bob": "NP", "odd": "?"}


def test_parse_chage_expiry():
    assert parse_chage_expiry("Last password change\t\t\t\t\t: Oct 20, 2026\n"
                              "Account expires\t\t\t\t\t\t: never\n") is None
    assert parse_chage_expiry("Account expires\t: Jan 02, 1970\n") == dt.date(1970, 1, 2)
    assert parse_chage_expiry("Account expires\t: 2099-01-01\n") == "?"
    assert parse_chage_expiry("nothing useful") == "?"


# ---- snapshot

def test_snapshot_relations(files, fake_runner):
    snap = reader(files, fake_runner).snapshot()
    assert snap.complete and snap.notes == ()
    assert snap.uid_range == UidRange(1000, 60000)
    assert snap.groups_of("alice") == ("alice", "adm", "sudo", "developers")
    assert snap.members_of("developers") == ("alice", "bob")
    assert snap.members_of("alice") == ("alice",)                  # primary-group member
    assert snap.members_of("missing") == ()
    human = {u.name: snap.is_human(u) for u in snap.users}
    assert human == {"root": False, "daemon": False, "sshd": False, "alice": True, "bob": True, "nobody": False}
    assert snap.shells == ("/bin/sh", "/bin/bash", "/usr/bin/bash")


def test_unreadable_passwd_or_group_makes_the_snapshot_incomplete(files, fake_runner):
    files["passwd"].unlink()
    snap = reader(files, fake_runner).snapshot()
    assert not snap.complete and "Cannot read" in snap.errors[0] and snap.users == ()


def test_permission_denied_is_reported(files, fake_runner, monkeypatch):
    from pathlib import Path
    real = Path.read_text

    def deny(self, *args, **kwargs):
        if self == files["group"]:
            raise PermissionError(13, "Permission denied")
        return real(self, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", deny)
    snap = reader(files, fake_runner).snapshot()
    assert not snap.complete and "Permission denied" in snap.errors[0]


def test_missing_login_defs_uses_debian_defaults(files, fake_runner):
    files["login.defs"].unlink()
    files["shells"].unlink()
    snap = reader(files, fake_runner).snapshot()
    assert snap.complete and snap.uid_range == UidRange(1000, 60000) and snap.shells == ()
    assert any("default human UID range" in n for n in snap.notes)


def test_malformed_lines_are_noted(files, fake_runner):
    files["passwd"].write_text(PASSWD + "garbage line\n")
    snap = reader(files, fake_runner).snapshot()
    assert snap.complete and "Skipped 1 malformed" in snap.notes[0]


# ---- sudo-only reads

def test_password_states_need_sudo_and_run_the_read_only_command(files, fake_runner):
    r = reader(files, fake_runner)
    assert "needs sudo" in r.password_states(False).error and fake_runner.calls == []
    fake_runner.script(["passwd", "--status", "--all"], stdout="alice P 10/20/2026 0 99999 7 -1\n")
    result = r.password_states(True)
    assert result.error is None and result.values["alice"].state == "P"
    assert fake_runner.calls == [(("passwd", "--status", "--all"), True)]


@pytest.mark.parametrize("outcome,returncode,stdout,stderr,expected", [
    (Outcome.DENIED, 1, "", "sudo: a password is required", "sudo refused"),
    (Outcome.TIMEOUT, None, "", "", "timed out"),
    (Outcome.FAILURE, 1, "", "passwd: permission denied\nmore", "failed: passwd: permission denied"),
    (Outcome.SUCCESS, 0, "garbage\n", "", "Unexpected output"),
])
def test_password_state_failures(files, fake_runner, outcome, returncode, stdout, stderr, expected):
    fake_runner.script(["passwd", "--status", "--all"], stdout=stdout, stderr=stderr,
                       returncode=returncode, outcome=outcome)
    result = reader(files, fake_runner).password_states(True)
    assert result.values == {} and expected in result.error


def test_expiry(files, fake_runner):
    r = reader(files, fake_runner, today=lambda: dt.date(2026, 10, 25))
    assert "needs sudo" in r.expiry("alice", False).error
    fake_runner.script(["chage", "--list", "--", "alice"], stdout="Account expires\t: never\n")
    assert r.expiry("alice", True).values == {"expires": None, "expired": False}
    fake_runner.script(["chage", "--list", "--", "alice"], stdout="Account expires\t: Jan 02, 1970\n")
    assert r.expiry("alice", True).values["expired"] is True
    fake_runner.script(["chage", "--list", "--", "alice"], stdout="Account expires\t: Dec 31, 2099\n")
    assert r.expiry("alice", True).values["expired"] is False
    fake_runner.script(["chage", "--list", "--", "alice"], stdout="odd\n")
    assert "Unexpected output" in r.expiry("alice", True).error
    fake_runner.script(["chage", "--list", "--", "alice"], returncode=1, outcome=Outcome.DENIED,
                       stderr="sudo: a password is required")
    assert "sudo refused" in r.expiry("alice", True).error


@pytest.mark.parametrize("text,expected", [
    ("# HOME=/home\n", "/home"), ("HOME=/srv/users\n", "/srv/users"), ('HOME="/srv/users/"\n', "/srv/users"),
    ("HOME=relative\n", "/home"), ("HOME=/a/../etc\n", "/home"), ("HOME=/a b\n", "/home"), ("", "/home"),
])
def test_parse_useradd_home(text, expected):
    assert parse_useradd_home(text) == expected


def test_snapshot_reads_the_home_base(files, fake_runner, tmp_path):
    defaults = tmp_path / "useradd"
    defaults.write_text("HOME=/srv/users\n")
    assert reader(files, fake_runner, useradd_defaults_path=defaults).snapshot().home_base == "/srv/users"
    assert reader(files, fake_runner, useradd_defaults_path=tmp_path / "missing").snapshot().home_base == "/home"


# ---- Stage 8.2: the GID range for groups

from pyoctopus.services.accounts import LocalGroup, UidRange, parse_gid_range  # noqa: E402


@pytest.mark.parametrize("text, expected", [
    ("GID_MIN 2000\nGID_MAX 50000\n", (2000, 50000)),
    ("UID_MIN 1000\n", (1000, 60000)),
    ("GID_MIN x\nGID_MAX 40000\n", (1000, 40000)),
    ("GID_MIN 5000\nGID_MAX 100\n", (1000, 60000)),                    # inconsistent: the defaults
    ("GID_MIN 0\n", (1000, 60000)),
])
def test_parse_gid_range(text, expected):
    gid_range = parse_gid_range(text)
    assert (gid_range.minimum, gid_range.maximum) == expected


def test_snapshot_reads_the_gid_range(account_reader, account_files):
    account_files["login.defs"].write_text("UID_MIN 1000\nUID_MAX 60000\nGID_MIN 1005\nGID_MAX 59000\n")
    snap = account_reader.snapshot()
    assert snap.gid_range == UidRange(1005, 59000)
    assert snap.is_user_group(LocalGroup("x", 1005, ())) and not snap.is_user_group(LocalGroup("y", 1004, ()))
    assert not snap.is_user_group(LocalGroup("nogroup", 65534, ()))
