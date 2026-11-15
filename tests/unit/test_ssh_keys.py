"""SSH public keys (Stage 4.6): parsing, validation, the authorized_keys helper and its command rules.

The helper is exercised for real, but only on temporary directories (never the real ~/.ssh: see
tests/conftest.py block_real_ssh_directory). Nothing here runs a subprocess.
"""

import base64
import hashlib
import json
import os
import stat

import pytest

from pyoctopus.core import ssh_key_helper as helper
from pyoctopus.core.command_rules import HELPER_SOURCE, python3, sshd
from pyoctopus.core.errors import CommandNotAllowed, ValidationError
from pyoctopus.core.results import CommandResult, Outcome
from pyoctopus.core.runner import CommandRunner
from pyoctopus.services.ssh_keys import (
    KeyReader,
    display_command,
    helper_argv,
    listing_from_json,
    parse_helper_result,
    parse_public_key,
    parse_sshd_key_files,
)
from tests.conftest import ECDSA_FP, ECDSA_KEY, ED25519_FP, ED25519_KEY


def string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def key(blob: bytes, key_type: str | None = None, comment: str = "c") -> str:
    key_type = key_type or blob[4:4 + int.from_bytes(blob[:4], "big")].decode()
    return f"{key_type} {base64.b64encode(blob).decode()} {comment}".strip()


def rsa_blob(bits: int) -> bytes:
    modulus = (1 << (bits - 1)) | 1
    return string(b"ssh-rsa") + string(b"\x01\x00\x01") + string(b"\x00" + modulus.to_bytes(bits // 8, "big"))


def ecdsa_blob(curve: str, length: int, key_type: str | None = None, sk: bool = False) -> bytes:
    blob = string((key_type or f"ecdsa-sha2-{curve}").encode()) + string(curve.encode()) + string(b"\x04" + b"\x01" * (length - 1))
    return blob + (string(b"ssh:") if sk else b"")


ED_BLOB = string(b"ssh-ed25519") + string(b"\x02" * 32)
SK_ED_BLOB = string(b"sk-ssh-ed25519@openssh.com") + string(b"\x03" * 32) + string(b"ssh:")


# ---- fingerprints and validation

def test_fingerprints_match_ssh_keygen():
    assert parse_public_key(ED25519_KEY).fingerprint == ED25519_FP
    assert parse_public_key(ECDSA_KEY).fingerprint == ECDSA_FP


@pytest.mark.parametrize("text,key_type,bits", [
    (ED25519_KEY, "ssh-ed25519", None),
    (ECDSA_KEY, "ecdsa-sha2-nistp256", None),
    (key(rsa_blob(3072)), "ssh-rsa", 3072),
    (key(rsa_blob(2048)), "ssh-rsa", 2048),
    (key(ecdsa_blob("nistp384", 97)), "ecdsa-sha2-nistp384", None),
    (key(ecdsa_blob("nistp521", 133)), "ecdsa-sha2-nistp521", None),
    (key(SK_ED_BLOB), "sk-ssh-ed25519@openssh.com", None),
    (key(ecdsa_blob("nistp256", 65, "sk-ecdsa-sha2-nistp256@openssh.com", sk=True)),
     "sk-ecdsa-sha2-nistp256@openssh.com", None),
    ("  " + ED25519_KEY + "\n", "ssh-ed25519", None),                  # surrounding whitespace / newline
])
def test_supported_keys(text, key_type, bits):
    parsed = parse_public_key(text)
    assert (parsed.type, parsed.bits) == (key_type, bits)
    assert parsed.line == text.strip()


def test_comment_is_optional():
    parsed = parse_public_key(" ".join(ED25519_KEY.split()[:2]))
    assert parsed.comment == "" and parsed.line.count(" ") == 1


@pytest.mark.parametrize("text,reason", [
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----", "PRIVATE"),
    ("-----BEGIN RSA PRIVATE KEY-----", "PRIVATE"),
    (ED25519_KEY + "\n" + ECDSA_KEY, "one line"),
    ("command=\"/bin/sh\" " + ED25519_KEY, "options"),
    ("from=\"10.0.0.1\" " + ED25519_KEY, "options"),
    ("ssh-dss AAAAB3NzaC1kc3MAAACBAP== x", "DSA"),
    ("ssh-ed25519 not*base64", "base64"),
    ("ssh-ed25519", "missing"),
    ("", "no key"),
    (key(rsa_blob(3072), "ssh-ed25519"), "not 'ssh-ed25519'"),
    (key(rsa_blob(1024)), "at least 2048"),
    (key(string(b"ssh-ed25519") + string(b"\x01" * 31)), "32 bytes"),
    (key(ED_BLOB + b"junk"), "unexpected data"),
    (key(string(b"ssh-ed25519")), "truncated"),
    (key(ecdsa_blob("nistp384", 97, "ecdsa-sha2-nistp256")), "curve"),
    (key(ecdsa_blob("nistp256", 64)), "point"),
    (ED25519_KEY + " evil\x1b[31m", "control"),
    (ED25519_KEY + " " + "x" * 300, "comment"),
    ("ssh-ed25519 " + "A" * 20000, "too long"),
])
def test_rejected_keys(text, reason):
    with pytest.raises(ValidationError, match=reason):
        parse_public_key(text)


def test_non_text_is_rejected():
    with pytest.raises(ValueError):
        helper.validate_public_key(b"ssh-ed25519")


# ---- reading authorized_keys

def test_parse_authorized_keys():
    text = "\n".join([
        "# my keys",
        "",
        ED25519_KEY,
        'command="echo hi there",no-pty ' + ECDSA_KEY,
        "ssh-dss " + base64.b64encode(b"x").decode() + " old",
        "garbage line",
        "ssh-rsa !!!",
    ])
    keys, skipped = helper.parse_authorized_keys(text)
    assert [(k["line"], k["type"], k["options"], k["supported"]) for k in keys] == [
        (3, "ssh-ed25519", False, True), (4, "ecdsa-sha2-nistp256", True, True), (5, "ssh-dss", False, False)]
    assert keys[0]["fingerprint"] == ED25519_FP and keys[1]["fingerprint"] == ECDSA_FP
    assert keys[0]["comment"] == "pyoctopus-test" and skipped == [6, 7]


def test_option_with_escaped_quote_and_no_key():
    keys, skipped = helper.parse_authorized_keys('command="a\\"b c" ' + ED25519_KEY + "\nonlyoptions")
    assert keys[0]["fingerprint"] == ED25519_FP and skipped == [2]


# ---- the helper on a temporary home

@pytest.fixture
def home(tmp_path):
    path = tmp_path / "home" / "bob"
    path.mkdir(parents=True)
    path.chmod(0o755)
    return path


def run(op, *args, stdin="", home):
    return helper.run(op, list(args), stdin, home=str(home))


def keys_file(home):
    return home / ".ssh" / "authorized_keys"


def test_missing_ssh_directory_is_an_empty_list(home):
    status, result = run("list", home=home)
    assert status == 0 and result["keys"] == [] and not result["dir_exists"] and result["sha256"] == "none"
    assert not (home / ".ssh").exists()                                 # listing creates nothing


def test_add_creates_directory_and_file_with_safe_modes(home):
    status, result = run("add", "none", stdin=ED25519_KEY, home=home)
    assert status == 0, result
    assert stat.S_IMODE((home / ".ssh").stat().st_mode) == 0o700
    assert stat.S_IMODE(keys_file(home).stat().st_mode) == 0o600
    assert keys_file(home).read_text() == ED25519_KEY + "\n"
    assert [k["fingerprint"] for k in result["keys"]] == [ED25519_FP]
    assert result["file_uid"] == os.getuid() and result["file_mode"] == "0600"
    assert not [p for p in (home / ".ssh").iterdir() if p.name != "authorized_keys"]   # no temp file left


def test_add_preserves_every_other_line_byte_for_byte(home):
    (home / ".ssh").mkdir(mode=0o700)
    original = "# keep me\n" + 'from="10.0.0.0/8" ' + ECDSA_KEY + "\nunreadable junk\n\n" + "ssh-rsa !!!"
    keys_file(home).write_text(original)
    expected = hashlib.sha256(original.encode()).hexdigest()
    status, _ = run("add", expected, stdin=ED25519_KEY, home=home)
    assert status == 0
    assert keys_file(home).read_text() == original + "\n" + ED25519_KEY + "\n"   # newline added only between


def test_add_refuses_duplicates_and_stale_content(home):
    run("add", "none", stdin=ED25519_KEY, home=home)
    current = hashlib.sha256(keys_file(home).read_bytes()).hexdigest()
    status, result = run("add", current, stdin=ED25519_KEY + " other-comment", home=home)
    assert status == 2 and "already authorized" in result["error"]
    status, result = run("add", "0" * 64, stdin=ECDSA_KEY, home=home)
    assert status == 2 and "changed since it was shown" in result["error"]
    status, result = run("add", current, stdin="ssh-rsa AAAA", home=home)
    assert status == 2 and "key data" in result["error"]


def test_remove_only_the_selected_key(home):
    (home / ".ssh").mkdir(mode=0o700)
    original = "# header\n" + ED25519_KEY + "\n" + ECDSA_KEY + "\n# footer\n"
    keys_file(home).write_text(original)
    keys_file(home).chmod(0o644)
    status, result = run("remove", ECDSA_FP, hashlib.sha256(original.encode()).hexdigest(), home=home)
    assert status == 0, result
    assert keys_file(home).read_text() == "# header\n" + ED25519_KEY + "\n# footer\n"
    assert stat.S_IMODE(keys_file(home).stat().st_mode) == 0o600        # rewritten as 0600
    assert [k["fingerprint"] for k in result["keys"]] == [ED25519_FP]


def test_remove_refusals(home):
    status, result = run("remove", ED25519_FP, "none", home=home)
    assert status == 2 and "no authorized_keys" in result["error"]
    (home / ".ssh").mkdir(mode=0o700)
    content = ED25519_KEY + "\n" + ED25519_KEY + " copy\n"
    keys_file(home).write_text(content)
    digest = hashlib.sha256(content.encode()).hexdigest()
    status, result = run("remove", ED25519_FP, digest, home=home)
    assert status == 2 and "appears 2 times" in result["error"]
    status, result = run("remove", ECDSA_FP, digest, home=home)
    assert status == 2 and "appears 0 times" in result["error"]
    status, result = run("remove", ED25519_FP, "0" * 64, home=home)
    assert status == 2 and "changed since" in result["error"]
    assert keys_file(home).read_text() == content                         # untouched


def test_symlinked_ssh_directory_is_refused(home, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (home / ".ssh").symlink_to(target)
    for op, args in (("list", ()), ("add", ("none",))):
        status, result = run(op, *args, stdin=ED25519_KEY, home=home)
        assert status == 2 and "symlink or not a directory" in result["error"]
    assert list(target.iterdir()) == []                                  # nothing written through it


def test_symlinked_authorized_keys_is_refused(home, tmp_path):
    (home / ".ssh").mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_text("do not touch\n")
    keys_file(home).symlink_to(victim)
    status, result = run("add", "none", stdin=ED25519_KEY, home=home)
    assert status == 2 and "symlink" in result["error"]
    assert victim.read_text() == "do not touch\n"


def test_non_regular_authorized_keys_is_refused(home):
    (home / ".ssh").mkdir(mode=0o700)
    os.mkfifo(keys_file(home))
    status, result = run("list", home=home)
    assert status == 2 and "not a regular file" in result["error"]


def test_unsafe_home_is_refused(home):
    home.chmod(0o777)
    status, result = run("list", home=home)
    assert status == 2 and "writable by others" in result["error"]


def test_missing_home_is_refused(tmp_path):
    status, result = helper.run("list", [], "", home=str(tmp_path / "nowhere"))
    assert status == 2 and "cannot open the home directory" in result["error"]


def test_loose_ssh_directory_is_reported_then_tightened(home):
    (home / ".ssh").mkdir()
    (home / ".ssh").chmod(0o775)
    assert run("list", home=home)[1]["dir_mode"] == "0775"
    status, result = run("add", "none", stdin=ED25519_KEY, home=home)
    assert status == 0 and stat.S_IMODE((home / ".ssh").stat().st_mode) == 0o700 and result["dir_mode"] == "0700"


def test_oversized_file_is_refused(home):
    (home / ".ssh").mkdir(mode=0o700)
    keys_file(home).write_bytes(b"#" * (helper.MAX_FILE_SIZE + 1))
    status, result = run("list", home=home)
    assert status == 2 and "larger than 1 MiB" in result["error"]


def test_helper_refuses_to_run_as_root(home, monkeypatch):
    monkeypatch.setattr(helper.os, "getuid", lambda: 0)
    status, result = run("list", home=home)
    assert status == 2 and "must not run as root" in result["error"]


def test_files_owned_by_another_user_are_refused(home, monkeypatch):
    (home / ".ssh").mkdir(mode=0o700)
    real = os.getuid()
    monkeypatch.setattr(helper.os, "getuid", lambda: real + 1)          # we are now "someone else"
    status, result = run("list", home=home)
    assert status == 2 and "owned by another user" in result["error"]


def test_unknown_operation_and_wrong_arguments(home):
    assert run("delete-all", home=home)[1]["error"].startswith("unknown operation")
    assert run("add", home=home)[0] == 2
    assert run("list", "extra", home=home)[0] == 2


def test_main_prints_json(home, monkeypatch, capsys):
    monkeypatch.setattr(helper, "own_home", lambda: str(home))
    monkeypatch.setattr(helper.sys, "stdin", __import__("io").StringIO(ED25519_KEY))
    assert helper.main(["add", "none"]) == 0
    assert json.loads(capsys.readouterr().out)["keys"][0]["fingerprint"] == ED25519_FP
    assert helper.main([]) == 2


# ---- command rules and the runner

def test_python3_rule_accepts_only_the_helper():
    python3(["-I", "-S", "-c", HELPER_SOURCE, "list"])
    python3(["-I", "-S", "-c", HELPER_SOURCE, "add", "none"])
    python3(["-I", "-S", "-c", HELPER_SOURCE, "remove", ED25519_FP, "a" * 64])
    for args in (["-c", "import os; os.system('id')"],
                 ["-I", "-S", "-c", HELPER_SOURCE + "\nimport os", "list"],
                 ["-I", "-c", HELPER_SOURCE, "list"],
                 ["-I", "-S", "-c", HELPER_SOURCE],
                 ["-I", "-S", "-c", HELPER_SOURCE, "list", "x"],
                 ["-I", "-S", "-c", HELPER_SOURCE, "add", "nothex"],
                 ["-I", "-S", "-c", HELPER_SOURCE, "remove", "SHA256:short", "a" * 64],
                 ["-I", "-S", "-c", HELPER_SOURCE, "rm", "-rf"],
                 ["script.py"]):
        with pytest.raises(CommandNotAllowed):
            python3(args)


def test_sshd_rule():
    sshd(["-T", "-C", "user=bob,host=localhost,addr=127.0.0.1"])
    for args in (["-T"], ["-D"], ["-T", "-C", "user=bob"], ["-T", "-C", "user=-o x,host=localhost,addr=127.0.0.1"],
                 ["-T", "-C", "user=bob,host=localhost,addr=127.0.0.1", "-f", "/tmp/x"]):
        with pytest.raises(CommandNotAllowed):
            sshd(args)


def test_runner_runs_python3_only_as_a_target_user():
    runner = CommandRunner(euid=1000)
    argv = list(helper_argv("list"))
    assert runner.build_argv(argv, False, as_user="bob")[:5] == ["sudo", "-n", "-u", "bob", "--"]
    for kwargs in ({"privileged": True}, {"privileged": False}):
        with pytest.raises(CommandNotAllowed, match="as a target user"):
            runner.build_argv(argv, **kwargs)
    for user in ("root", "-o", "bob;id", "a" * 33, 5):
        with pytest.raises(CommandNotAllowed):
            runner.build_argv(argv, False, as_user=user)
    with pytest.raises(CommandNotAllowed, match="normally"):
        runner.build_argv(["usermod", "--lock", "--", "bob"], True, as_user="bob")


def test_display_command_abbreviates_the_helper():
    command = display_command("bob", "add", "none")
    assert command[:5] == ["sudo", "-n", "-u", "bob", "--"] and command[-2:] == ["add", "none"]
    assert "authorized_keys helper" in command[9] and HELPER_SOURCE not in command


# ---- turning helper output into a listing

def result(stdout="", outcome=Outcome.SUCCESS, stderr="", code=0):
    return CommandResult(("sudo",), code, stdout, stderr, 1, outcome, True)


def test_parse_helper_result():
    good = json.dumps({"ok": True, "home": "/home/bob", "keys": [], "skipped": [], "sha256": "none"})
    assert parse_helper_result(result(good)).path == "/home/bob/.ssh/authorized_keys"
    assert parse_helper_result(result(json.dumps({"ok": False, "error": "nope"}), Outcome.FAILURE, code=2)).error == "nope"
    assert "sudo refused" in parse_helper_result(result(outcome=Outcome.DENIED, code=1)).error
    assert "timed out" in parse_helper_result(result(outcome=Outcome.TIMEOUT, code=None)).error
    assert parse_helper_result(result("Traceback\nboom", Outcome.FAILURE, code=1)).error == "Traceback"
    assert "exit code 1" in parse_helper_result(result(outcome=Outcome.FAILURE, code=1)).error
    assert listing_from_json({"ok": False}).error


def test_sshd_key_file_parsing():
    assert parse_sshd_key_files("port 22\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n") == \
        ".ssh/authorized_keys .ssh/authorized_keys2"
    assert parse_sshd_key_files("port 22\n") is None


def test_key_reader_notes(fake_runner, ssh_sim):
    home = ssh_sim["home"]("bob")
    (home / ".ssh").mkdir(mode=0o755)
    (home / ".ssh" / "authorized_keys").write_text(ED25519_KEY + "\njunk\n")
    (home / ".ssh" / "authorized_keys").chmod(0o644)
    reader = KeyReader(fake_runner)
    listing = reader.listing("bob")
    assert listing.error is None and [k.fingerprint for k in listing.keys] == [ED25519_FP]
    assert listing.keys[0].short_fingerprint == "SHA256:ivYpBwZ…+Sbw6U"
    notes = " ".join(listing.notes)
    assert "line 2" in notes or "lines 2" in notes
    assert "mode 0755" in notes and "mode 0644" in notes and "Warning" not in notes
    ssh_sim["sshd"] = "authorizedkeysfile /etc/ssh/keys/%u\n"
    assert any("not the default" in n for n in reader.listing("bob").notes)
    ssh_sim["sshd"] = None
    assert any("not installed" in n for n in reader.listing("bob").notes)


def test_key_reader_reports_a_failing_sshd_and_helper(fake_runner, ssh_sim):
    reader = KeyReader(fake_runner)
    ssh_sim["sshd"] = "fail"
    assert any("could not be checked" in n for n in reader.listing("bob").notes)
    ssh_sim["sshd"] = ""                                               # no AuthorizedKeysFile line: default
    assert reader.listing("bob").notes == ()
    ssh_sim["fail"] = (1, "sudo: a password is required", Outcome.DENIED)
    assert "sudo refused" in reader.listing("bob").error
