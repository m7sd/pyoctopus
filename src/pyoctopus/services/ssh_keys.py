"""SSH public keys in a user's ~/.ssh/authorized_keys (User & Access, Stage 4.6).

All file access goes through the fixed helper core/ssh_key_helper.py, run as the target user
(``sudo -n -u USER -- python3 -I -S -c <helper source> OP``); see that module for the file-safety
rules. This module validates keys, turns the helper's JSON into a ``KeyListing``, and checks where
the SSH server actually looks for keys:

    sudo -n -- sshd -T -C user=USER,host=localhost,addr=127.0.0.1

reports the effective ``AuthorizedKeysFile`` for that user, Match blocks included. If it is not the
default (.ssh/authorized_keys .ssh/authorized_keys2), PyOctopus warns that changes to
~/.ssh/authorized_keys may have no effect. If sshd is not installed, that is said too.

Keys are identified by their SHA256 fingerprint (as ``ssh-keygen -l`` prints it). Only the
fingerprint, type and comment are stored in the audit trail, never the key itself.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field

from pyoctopus.core import ssh_key_helper as helper
from pyoctopus.core.command_rules import HELPER_SOURCE
from pyoctopus.core.errors import ValidationError
from pyoctopus.core.results import CommandResult, Outcome
from pyoctopus.core.runner import Runner

DEFAULT_KEY_FILES = ".ssh/authorized_keys .ssh/authorized_keys2"
HELPER_ID = hashlib.sha256(HELPER_SOURCE.encode("utf-8")).hexdigest()[:12]
WEAK_RSA_BITS = 3072
NO_FILE = helper.NO_FILE


@dataclass(frozen=True)
class AuthorizedKey:
    line: int
    type: str
    fingerprint: str
    comment: str
    options: bool          # the line has options such as command= or from= (shown, not editable here)
    supported: bool        # one of the key types PyOctopus accepts for new keys

    @property
    def short_fingerprint(self) -> str:
        return self.fingerprint[:14] + "…" + self.fingerprint[-6:]      # "SHA256:ivYpBwZ…Sbw6U"-style


@dataclass(frozen=True)
class KeyListing:
    path: str = ""
    keys: tuple[AuthorizedKey, ...] = ()
    skipped: tuple[int, ...] = ()            # line numbers that could not be read
    sha256: str = NO_FILE                    # content hash; NO_FILE when authorized_keys does not exist
    dir_exists: bool = False
    file_exists: bool = False
    dir_mode: str | None = None
    file_mode: str | None = None
    file_uid: int | None = None
    file_gid: int | None = None
    uid: int | None = None
    gid: int | None = None
    error: str | None = None
    notes: tuple[str, ...] = field(default=())

    def by_fingerprint(self, fp: str) -> AuthorizedKey | None:
        return next((k for k in self.keys if k.fingerprint == fp), None)


@dataclass(frozen=True)
class PublicKey:
    type: str
    fingerprint: str
    comment: str
    line: str                                # normalised "type base64 [comment]"
    bits: int | None = None


def parse_public_key(text: str) -> PublicKey:
    """Validate a pasted public key; raises ValidationError with a user-readable reason."""
    try:
        key_type, blob, comment, details = helper.validate_public_key(text)
    except ValueError as exc:
        raise ValidationError(f"Not a usable public key: {exc}.") from None
    line = f"{key_type} {base64.b64encode(blob).decode('ascii')}" + (f" {comment}" if comment else "")
    return PublicKey(key_type, helper.fingerprint(blob), comment, line, details.get("bits"))


def helper_argv(op: str, *args: str) -> tuple[str, ...]:
    return ("python3", "-I", "-S", "-c", HELPER_SOURCE, op, *args)


def display_command(username: str, op: str, *args: str) -> list[str]:
    """The command as shown to the administrator and stored in the audit trail (source abbreviated)."""
    return ["sudo", "-n", "-u", username, "--", "python3", "-I", "-S", "-c",
            f"<PyOctopus authorized_keys helper {HELPER_ID}>", op, *args]


def listing_from_json(data: dict) -> KeyListing:
    if not data.get("ok"):
        return KeyListing(error=str(data.get("error") or "the helper reported an error"))
    keys = tuple(AuthorizedKey(int(k["line"]), str(k["type"]), str(k["fingerprint"]), str(k.get("comment", "")),
                               bool(k.get("options")), bool(k.get("supported"))) for k in data.get("keys", []))
    return KeyListing(path=f"{data.get('home')}/.ssh/authorized_keys", keys=keys,
                      skipped=tuple(int(n) for n in data.get("skipped", [])), sha256=str(data.get("sha256")),
                      dir_exists=bool(data.get("dir_exists")), file_exists=bool(data.get("file_exists")),
                      dir_mode=data.get("dir_mode"), file_mode=data.get("file_mode"),
                      file_uid=data.get("file_uid"), file_gid=data.get("file_gid"),
                      uid=data.get("uid"), gid=data.get("gid"))


def parse_helper_result(result: CommandResult) -> KeyListing:
    """The helper prints one JSON object; anything else (sudo refusal, missing python3 …) is an error."""
    try:
        data = json.loads(result.stdout or "")
    except ValueError:
        data = None
    if isinstance(data, dict):
        return listing_from_json(data)
    if result.outcome is Outcome.DENIED:
        return KeyListing(error="sudo refused to run the helper as that user (authentication expired?).")
    if result.outcome is Outcome.TIMEOUT:
        return KeyListing(error="the authorized_keys helper timed out.")
    message = (result.stderr or result.stdout or "").strip().splitlines()
    return KeyListing(error=message[0] if message else f"the helper failed (exit code {result.returncode})")


def parse_sshd_key_files(text: str) -> str | None:
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if key.lower() == "authorizedkeysfile":
            return value.strip()
    return None


class KeyReader:
    def __init__(self, runner: Runner) -> None:
        self.runner = runner

    def listing(self, username: str) -> KeyListing:
        result = self.runner.run(list(helper_argv("list")), as_user=username, timeout=15)
        listing = parse_helper_result(result)
        if listing.error:
            return listing
        notes = []
        if listing.skipped:
            notes.append(f"{len(listing.skipped)} line(s) could not be read (lines "
                         f"{', '.join(map(str, listing.skipped))}); they are kept unchanged.")
        if listing.dir_mode not in (None, "0700"):
            notes.append(f"~/.ssh has mode {listing.dir_mode}; PyOctopus sets 0700 when it changes the keys.")
        if listing.file_mode not in (None, "0600"):
            notes.append(f"authorized_keys has mode {listing.file_mode}; PyOctopus writes it as 0600.")
        return _with_notes(listing, notes + self.key_file_notes(username))

    def key_file_notes(self, username: str) -> list[str]:
        """Warn when sshd looks somewhere other than ~/.ssh/authorized_keys for this user."""
        result = self.runner.run(["sshd", "-T", "-C", f"user={username},host=localhost,addr=127.0.0.1"],
                                 privileged=True, timeout=10)
        if result.outcome is Outcome.ERROR and result.returncode is None:
            return ["The SSH server (sshd) is not installed here, so its key file setting was not checked."]
        if not result.ok:
            return ["The SSH server's key file setting could not be checked ('sshd -T' failed)."]
        files = parse_sshd_key_files(result.stdout)
        if files is None or " ".join(files.split()) == DEFAULT_KEY_FILES:
            return []
        return [f"Warning: sshd's AuthorizedKeysFile for this user is '{files}', not the default "
                f"'{DEFAULT_KEY_FILES}'. Keys changed here may have no effect on SSH logins."]


def _with_notes(listing: KeyListing, notes: list[str]) -> KeyListing:
    from dataclasses import replace
    return replace(listing, notes=tuple(notes))
