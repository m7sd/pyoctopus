"""PyOctopus authorized_keys helper (User & Access, Stage 4.6).

This file is run, unchanged, AS THE TARGET USER:

    sudo -n -u USER -- python3 -I -S -c <this file's source> list
    sudo -n -u USER -- python3 -I -S -c <this file's source> add EXPECTED_SHA256      (public key on stdin)
    sudo -n -u USER -- python3 -I -S -c <this file's source> remove FINGERPRINT EXPECTED_SHA256

The argument rule for python3 (core/command_rules.py) accepts only this exact source, so no other
code can be run this way. Running as the user, not root, means the kernel limits even a mistake here
to files that user could already change; a symlink planted in their home cannot reach anything else.

Safety inside the helper:
* the home comes from the password database (never $HOME or an argument);
* every step is opened relative to the previous directory with O_NOFOLLOW: a symlinked ~/.ssh or
  authorized_keys is refused, as is a non-regular file, a file owned by someone else, or a home
  that is group/world-writable (sshd's StrictModes would ignore the keys anyway);
* ~/.ssh is created 0700 if missing and tightened to 0700 when changed; authorized_keys is always
  written 0600, through a temporary file (O_CREAT|O_EXCL|O_NOFOLLOW) that is fsynced and renamed
  into place, so other lines (including option lines and comments) are kept byte for byte;
* EXPECTED_SHA256 is the content hash the administrator saw: a file changed in between is refused;
* only public keys are accepted; the key arrives on stdin and is validated again here.

Output is one JSON object on stdout; exit status 0 on success, 2 when refused.
Standard library only: it must run with -I -S and without PyOctopus installed for that user.
"""

import base64
import binascii
import hashlib
import json
import os
import pwd
import stat
import sys

KEY_TYPES = (
    "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
)
ECDSA_POINT_LENGTH = {"nistp256": 65, "nistp384": 97, "nistp521": 133}
MIN_RSA_BITS = 2048
MAX_FILE_SIZE = 1024 * 1024
MAX_KEY_LINE = 16 * 1024
MAX_COMMENT = 256
NO_FILE = "none"                 # EXPECTED_SHA256 when authorized_keys does not exist yet


class Refused(Exception):
    pass


# ---------------------------------------------------------------- parsing (also imported by PyOctopus)

def fingerprint(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def _read_string(blob, offset):
    if offset + 4 > len(blob):
        raise ValueError("truncated key data")
    length = int.from_bytes(blob[offset:offset + 4], "big")
    end = offset + 4 + length
    if end > len(blob):
        raise ValueError("truncated key data")
    return blob[offset + 4:end], end


def key_details(key_type, blob):
    """Check the binary key against its declared type; return {"bits": n} for RSA, {} otherwise."""
    name, offset = _read_string(blob, 0)
    if name.decode("ascii", "replace") != key_type:
        raise ValueError(f"the key data is a {name.decode('ascii', 'replace')!r} key, not {key_type!r}")
    details = {}
    if key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        public, offset = _read_string(blob, offset)
        if len(public) != 32:
            raise ValueError("an Ed25519 public key must be 32 bytes")
    elif key_type == "ssh-rsa":
        _exponent, offset = _read_string(blob, offset)
        modulus, offset = _read_string(blob, offset)
        bits = int.from_bytes(modulus, "big").bit_length()
        if bits < MIN_RSA_BITS:
            raise ValueError(f"RSA keys must have at least {MIN_RSA_BITS} bits (this one has {bits})")
        details["bits"] = bits
    else:                                                          # ECDSA and security-key ECDSA
        curve, offset = _read_string(blob, offset)
        curve = curve.decode("ascii", "replace")
        if not key_type.endswith(curve) and not (key_type.startswith("sk-") and curve == "nistp256"):
            raise ValueError("the curve does not match the key type")
        point, offset = _read_string(blob, offset)
        if len(point) != ECDSA_POINT_LENGTH.get(curve, -1) or point[:1] != b"\x04":
            raise ValueError("invalid elliptic-curve point")
    if key_type.startswith("sk-"):
        _application, offset = _read_string(blob, offset)
    if offset != len(blob):
        raise ValueError("unexpected data after the key")
    return details


def validate_public_key(text):
    """Strictly validate one public key to ADD. Returns (type, blob, comment, details); raises ValueError."""
    if not isinstance(text, str):
        raise ValueError("the key must be text")
    if "PRIVATE KEY" in text or "-----BEGIN" in text:
        raise ValueError("this looks like a PRIVATE key; paste the public key (the .pub file) only")
    text = text.strip()
    if not text:
        raise ValueError("no key was given")
    if len(text) > MAX_KEY_LINE:
        raise ValueError("the key is too long")
    if "\n" in text or "\r" in text:
        raise ValueError("paste exactly one key, on one line")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text.replace("\t", " ")):
        raise ValueError("the key contains control characters")
    parts = text.split(None, 2)
    if parts[0] not in KEY_TYPES:
        if parts[0].startswith(("ssh-dss", "dsa")):
            raise ValueError("DSA keys are not accepted (they are obsolete and disabled in OpenSSH)")
        raise ValueError(f"unsupported key type or key options {parts[0]!r}; options such as "
                         "command= or from= are not accepted")
    if len(parts) < 2:
        raise ValueError("the key data is missing")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("the key data is not valid base64") from None
    details = key_details(parts[0], blob)
    comment = parts[2].strip() if len(parts) > 2 else ""
    if len(comment) > MAX_COMMENT or not comment.isprintable():
        raise ValueError("the comment is too long or not printable")
    return parts[0], blob, comment, details


def _split_options(line):
    """Return (options, rest) for an authorized_keys line that starts with options."""
    quoted = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and quoted and i + 1 < len(line):
            i += 2
            continue
        if ch == '"':
            quoted = not quoted
        elif ch in " \t" and not quoted:
            return line[:i], line[i:].lstrip()
        i += 1
    return line, ""


def parse_line(line):
    """One authorized_keys line -> dict, or None for a blank/comment line. Raises ValueError if unreadable."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    options = ""
    parts = stripped.split(None, 2)
    if parts[0] not in KEY_TYPES and not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        options, rest = _split_options(stripped)
        parts = rest.split(None, 2)
    if len(parts) < 2:
        raise ValueError("no key data")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid base64") from None
    return {"type": parts[0], "fingerprint": fingerprint(blob), "comment": parts[2].strip() if len(parts) > 2 else "",
            "options": bool(options), "supported": parts[0] in KEY_TYPES}


def parse_authorized_keys(text):
    """(keys, unreadable line numbers). Each key: type, fingerprint, comment, options, supported, line."""
    keys, skipped = [], []
    for number, line in enumerate(text.splitlines(), 1):
        try:
            entry = parse_line(line)
        except ValueError:
            skipped.append(number)
            continue
        if entry is not None:
            entry["line"] = number
            keys.append(entry)
    return keys, skipped


# ---------------------------------------------------------------- file handling (as the target user)

def own_home():
    return pwd.getpwuid(os.getuid()).pw_dir


def _mode(st):
    return format(stat.S_IMODE(st.st_mode), "04o")


def _open_dir(name, dir_fd=None):
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)


def _inspect(home, create_dir):
    """Open home and ~/.ssh safely. Returns (state, ssh_fd or None, content bytes or None)."""
    uid = os.getuid()
    if uid == 0:
        raise Refused("the helper must not run as root")
    state = {"home": home, "uid": uid, "gid": os.getgid(), "dir_exists": False, "file_exists": False,
             "dir_mode": None, "file_mode": None, "file_uid": None, "file_gid": None, "sha256": NO_FILE}
    try:
        home_fd = _open_dir(home)
    except OSError as exc:
        raise Refused(f"cannot open the home directory {home}: {exc.strerror}") from None
    try:
        st = os.fstat(home_fd)
        if st.st_uid not in (uid, 0) or st.st_mode & 0o022:
            raise Refused(f"{home} is writable by others or owned by another user; sshd would ignore its keys")
        try:
            ssh_fd = _open_dir(".ssh", home_fd)
        except FileNotFoundError:
            if not create_dir:
                return state, None, None
            os.mkdir(".ssh", 0o700, dir_fd=home_fd)
            ssh_fd = _open_dir(".ssh", home_fd)
        except OSError as exc:
            raise Refused(f"{home}/.ssh is a symlink or not a directory ({exc.strerror}); fix it by hand") from None
    finally:
        os.close(home_fd)
    st = os.fstat(ssh_fd)
    if st.st_uid != uid:
        os.close(ssh_fd)
        raise Refused(f"{home}/.ssh is owned by another user")
    state.update(dir_exists=True, dir_mode=_mode(st))
    try:
        file_fd = os.open("authorized_keys", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=ssh_fd)
    except FileNotFoundError:
        return state, ssh_fd, None
    except OSError as exc:
        os.close(ssh_fd)
        raise Refused(f"{home}/.ssh/authorized_keys is a symlink or cannot be opened ({exc.strerror})") from None
    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused(f"{home}/.ssh/authorized_keys is not a regular file")
        if st.st_uid != uid:
            raise Refused(f"{home}/.ssh/authorized_keys is owned by another user")
        if st.st_size > MAX_FILE_SIZE:
            raise Refused(f"{home}/.ssh/authorized_keys is larger than 1 MiB")
        content = os.read(file_fd, MAX_FILE_SIZE + 1)
    except Refused:
        os.close(ssh_fd)
        raise
    finally:
        os.close(file_fd)
    state.update(file_exists=True, file_mode=_mode(st), file_uid=st.st_uid, file_gid=st.st_gid,
                 sha256=hashlib.sha256(content).hexdigest())
    return state, ssh_fd, content


def _write(ssh_fd, content):
    tmp = ".authorized_keys.pyoctopus-" + os.urandom(6).hex()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=ssh_fd)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(content)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        os.unlink(tmp, dir_fd=ssh_fd)
        raise
    os.close(fd)
    os.replace(tmp, "authorized_keys", src_dir_fd=ssh_fd, dst_dir_fd=ssh_fd)
    os.fchmod(ssh_fd, 0o700)
    os.fsync(ssh_fd)


def _listing(state, content):
    keys, skipped = parse_authorized_keys(content.decode("utf-8", "replace") if content else "")
    return dict(state, ok=True, keys=keys, skipped=skipped)


def run(op, args, stdin_text="", home=None):
    """Perform one operation; returns (exit status, result dict). ``home`` is only for tests."""
    home = home if home is not None else own_home()
    ssh_fd = None
    try:
        if op == "list" and not args:
            state, ssh_fd, content = _inspect(home, create_dir=False)
            return 0, _listing(state, content)
        if op == "add" and len(args) == 1:
            key_type, blob, comment, _details = validate_public_key(stdin_text)
            state, ssh_fd, content = _inspect(home, create_dir=True)
            if state["sha256"] != args[0]:
                raise Refused("authorized_keys changed since it was shown; reload and try again")
            keys, _ = parse_authorized_keys(content.decode("utf-8", "replace") if content else "")
            new_fp = fingerprint(blob)
            if any(k["fingerprint"] == new_fp for k in keys):
                raise Refused(f"this key ({new_fp}) is already authorized")
            line = f"{key_type} {base64.b64encode(blob).decode('ascii')}" + (f" {comment}" if comment else "")
            old = content or b""
            separator = b"\n" if old and not old.endswith(b"\n") else b""
            _write(ssh_fd, old + separator + line.encode("utf-8") + b"\n")
            state, ssh_fd2, content = _inspect(home, create_dir=False)
            os.close(ssh_fd2)
            return 0, _listing(state, content)
        if op == "remove" and len(args) == 2:
            target, expected = args
            state, ssh_fd, content = _inspect(home, create_dir=False)
            if ssh_fd is None or content is None:
                raise Refused("there is no authorized_keys file")
            if state["sha256"] != expected:
                raise Refused("authorized_keys changed since it was shown; reload and try again")
            lines = content.split(b"\n")
            matches = []
            for index, raw in enumerate(lines):
                try:
                    entry = parse_line(raw.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if entry and entry["fingerprint"] == target:
                    matches.append(index)
            if len(matches) != 1:
                raise Refused(f"the key {target} appears {len(matches)} times; edit the file by hand")
            del lines[matches[0]]
            _write(ssh_fd, b"\n".join(lines))
            state, ssh_fd2, content = _inspect(home, create_dir=False)
            os.close(ssh_fd2)
            return 0, _listing(state, content)
        raise Refused(f"unknown operation {op!r}")
    except (Refused, ValueError) as exc:
        return 2, {"ok": False, "error": str(exc)}
    except OSError as exc:
        return 2, {"ok": False, "error": f"{exc.strerror or exc}"}
    finally:
        if ssh_fd is not None:
            os.close(ssh_fd)


def main(argv):
    op, args = (argv[0], argv[1:]) if argv else ("", [])
    status, result = run(op, args, sys.stdin.read() if op == "add" else "")
    sys.stdout.write(json.dumps(result))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
