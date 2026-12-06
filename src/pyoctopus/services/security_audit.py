"""Security posture scan and SSH login monitoring (Security, module 6, Stage 7.1). Read-only.

Every check reads files or runs read-only commands; nothing is changed. All paths hang off an
injectable ``root`` so tests use a fake tree. Checks, by category:

* SSH: effective settings from ``sudo -n -- sshd -T`` when sudo is authenticated, otherwise
  /etc/ssh/sshd_config and its Include files (first value wins, as in sshd; Match blocks are
  ignored), with OpenSSH defaults for unset keywords: PermitRootLogin, PasswordAuthentication,
  PermitEmptyPasswords, MaxAuthTries, X11Forwarding.
  Login monitoring: failed SSH logins of the last 24 hours from /var/log/auth.log (readable by the
  adm group), or else the journal (``journalctl --unit=ssh.service …``, unprivileged, then with sudo).
  A source with at least ``failed_ssh_attempts`` failures within ``failed_ssh_window_minutes`` is a
  brute-force source; a successful login from such a source is reported as a possible compromise.
  Detections are stored in security_events (idempotent per burst, via the fingerprint).
* Local: failed password attempts on the machine itself (su, sudo, the text console, the login
  screen, polkit) from the same log, or else the journal's auth/authpriv facilities
  (``journalctl SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 …``). Each PAM "authentication failure" line is
  one attempt; su's "FAILED SU" and sudo's "N incorrect password attempts" lines count only for
  attempts without such a PAM line. SSH (counted above) and other network logins (a remote host in
  rhost=) are left out. A user with at least ``failed_ssh_attempts`` failures within
  ``failed_ssh_window_minutes`` is reported as WARN. These findings have no IP address, so they
  cannot be blocked with 'b'; the remediation points to User & Access instead.
* Network: UFW state (ufw.conf, and the live state with sudo), the default incoming policy
  (/etc/default/ufw), and listeners on all addresses (/proc/net/tcp, tcp6, udp, udp6) on sensitive
  ports.
* Accounts: non-root UID 0 accounts, system accounts with an interactive shell, and the
  ownership/mode of /etc/passwd, /etc/shadow and /etc/ssh/sshd_config.
* Kernel: kernel.randomize_va_space, net.ipv4.ip_forward, net.ipv4.conf.all.accept_redirects,
  fs.protected_symlinks, fs.protected_hardlinks.
* System: AppArmor (/sys/module/apparmor/parameters/enabled).

Each finding has a severity (FAIL, WARN, INFO, PASS), the observed value, the expected baseline, the
reason it matters and copy-ready remediation. Missing files or missing privileges produce INFO
findings or notes, never an exception. Each completed scan is audited as ``security.scan``.
"""

from __future__ import annotations

import datetime as dt
import glob
import ipaddress
import os
import re
import stat
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from pyoctopus.config import Thresholds
from pyoctopus.core.command_rules import JOURNALCTL_AUTH, JOURNALCTL_SSH
from pyoctopus.core.results import Outcome
from pyoctopus.core.runner import Runner
from pyoctopus.db.repositories import SecurityEventRepository
from pyoctopus.services.accounts import NOLOGIN_SHELLS, AccountReader
from pyoctopus.services.audit import AuditService
from pyoctopus.services.firewall_policy import parse_defaults
from pyoctopus.services.firewall_status import UfwStatusReader

SEVERITIES = ("FAIL", "WARN", "INFO", "PASS")
SSHD_EFFECTIVE = ("sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1")
SSH_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                "permitemptypasswords": "no", "maxauthtries": "6", "x11forwarding": "no"}
SSH_RELOAD = "sudo sshd -t && sudo systemctl reload ssh"
SSH_DROPIN = "/etc/ssh/sshd_config.d/99-pyoctopus-hardening.conf"
# Services that should not listen on every address of an Internet-facing host.
SENSITIVE_PORTS = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 111: "rpcbind", 135: "MS-RPC", 139: "NetBIOS", 445: "SMB",
    2049: "NFS", 2375: "Docker API (unencrypted)", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB",
}
SYSCTLS = (
    ("kernel.randomize_va_space", "kernel/randomize_va_space", "2",
     "Full address-space layout randomisation makes memory-corruption exploits much harder."),
    ("net.ipv4.ip_forward", "net/ipv4/ip_forward", "0",
     "A host that forwards packets acts as a router; unless intended (containers, VPN, gateway), it widens exposure."),
    ("net.ipv4.conf.all.accept_redirects", "net/ipv4/conf/all/accept_redirects", "0",
     "Accepting ICMP redirects lets an attacker on the network reroute this host's traffic."),
    ("fs.protected_symlinks", "fs/protected_symlinks", "1",
     "Without it, symlinks in world-writable directories enable classic /tmp race attacks."),
    ("fs.protected_hardlinks", "fs/protected_hardlinks", "1",
     "Without it, users can hard-link files they do not own, e.g. to keep a vulnerable setuid binary."),
)
_FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam|none) for (?:invalid user )?(\S*) "
                     r"from (\S+) port (\d+)")
_INVALID = re.compile(r"Invalid user (\S*) from (\S+) port (\d+)")
_ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+) port")
_TRADITIONAL = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) ")
_PAM_FAILURE = re.compile(r"\bpam_\w+\(([^:()\s]+):auth\): authentication failure;(.*)$")
_FAILED_SU = re.compile(r"\bsu(?:\[\d+\])?: FAILED SU \(to (\S+)\) (\S+) on ")
_SUDO_INCORRECT = re.compile(r"\bsudo(?:\[\d+\])?: +(\S+) : (\d+) incorrect password attempts?\b")
_PAM_FIELD = re.compile(r"(\w+)=(\S*)")
PAM_SERVICES = {"su-l": "su", "sudo-i": "sudo"}            # PAM service name -> the program
LOGIN_SCREENS = ("gdm", "lightdm", "sddm", "xdm")
# A su / sudo message is the same attempt as a PAM failure logged up to this long before it.
SAME_ATTEMPT = dt.timedelta(minutes=5)
ROTATED_NOTE = "Rotated logs (auth.log.1 …) are not read; older events are not counted."
LOG_ACCESS_FIX = ("Add the administrator to the adm group: sudo usermod --append --groups adm <user> "
                  "(log in again afterwards), or authenticate sudo with 'a'.")
NO_ADDRESS = "Local attempts have no IP address, so 'b' (block IP) does not apply."


@dataclass(frozen=True)
class Finding:
    id: str
    category: str            # SSH, Local, Network, Accounts, Kernel, System
    check: str
    severity: str            # FAIL, WARN, INFO, PASS
    value: str
    expected: str
    rationale: str
    remediation: str = ""
    # Offending source addresses (canonical IPs), most relevant first, for blocking them (Stage 7.2).
    source_ips: tuple[str, ...] = ()
    # False for findings about local logins: there is no address, so 'b' refuses instead of prompting.
    blockable: bool = True


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...] = ()
    finished: str = ""
    sudo: bool = False
    notes: tuple[str, ...] = ()
    audit_id: int | None = None

    @property
    def counts(self) -> dict[str, int]:
        counts = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    @property
    def summary(self) -> str:
        c = self.counts
        return f"{c['PASS']} passed · {c['WARN']} warnings · {c['FAIL']} failed"


@dataclass
class LoginEvents:
    source: str | None = None                                  # "authlog" or "journal"; None: unavailable
    failures: dict[str, list[dt.datetime]] = field(default_factory=lambda: defaultdict(list))
    users: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    accepted: dict[str, list[tuple[dt.datetime, str]]] = field(default_factory=lambda: defaultdict(list))
    note: str | None = None


@dataclass(frozen=True)
class LocalFailure:
    time: dt.datetime
    service: str             # su, sudo, login, gdm-password, polkit-1 …
    source: str              # the user who tried, or "(login screen)" / "(text console)" / "(unknown)"
    target: str              # the account whose password was tried

    @property
    def pair(self) -> str:
        return self.source if self.source == self.target else f"{self.source} -> {self.target}"


# --------------------------------------------------------------------------- pure parsers

def parse_sshd_effective(text: str) -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if key:
            values.setdefault(key.lower(), value.strip().lower())
    return values


def parse_listeners(text: str, proto: str) -> list[tuple[str, int, bool]]:
    """/proc/net/{tcp,tcp6,udp,udp6} -> [(proto, port, on_all_addresses)] for listening sockets."""
    found = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or ":" not in fields[1]:
            continue
        address, port_hex = fields[1].rsplit(":", 1)
        state = fields[3]
        if proto.startswith("tcp") and state != "0A":              # TCP_LISTEN
            continue
        if proto.startswith("udp") and state != "07":              # unconnected UDP socket
            continue
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        found.append((proto.rstrip("6"), port, set(address) == {"0"}))
    return found


def parse_log_time(line: str, now: dt.datetime) -> dt.datetime | None:
    """ISO timestamps (rsyslog default on Ubuntu 23.10+, journalctl short-iso) or 'Nov 18 10:00:00'."""
    first = line.split(" ", 1)[0]
    if first[:4].isdigit() and "T" in first:
        try:
            stamp = dt.datetime.fromisoformat(first)
        except ValueError:
            return None
        return stamp if stamp.tzinfo else stamp.replace(tzinfo=now.tzinfo)
    match = _TRADITIONAL.match(line)
    if not match:
        return None
    try:
        month = dt.datetime.strptime(match.group(1), "%b").month
        stamp = now.replace(month=month, day=int(match.group(2)), hour=int(match.group(3)),
                            minute=int(match.group(4)), second=int(match.group(5)), microsecond=0)
    except ValueError:
        return None
    return stamp.replace(year=stamp.year - 1) if stamp > now + dt.timedelta(days=1) else stamp


def parse_ssh_log(lines, now: dt.datetime, hours: int = 24) -> LoginEvents:
    """Failed and accepted SSH logins of the last ``hours``.

    Every "Failed …" line is one attempt. An "Invalid user" line opens a connection for an unknown
    user; it counts as one attempt only when no "Failed …" line follows for the same address and
    port (public-key-only servers log no "Failed password"), so attempts are not counted twice.
    """
    events = LoginEvents()
    since = now - dt.timedelta(hours=hours)
    invalid: dict[tuple[str, str], tuple[dt.datetime, str]] = {}
    failed_connections: set[tuple[str, str]] = set()
    for line in lines:
        if "sshd" not in line:
            continue
        stamp = parse_log_time(line, now)
        if stamp is None or stamp < since:
            continue
        if match := _FAILED.search(line):
            user, ip, port = match.group(1), match.group(2), match.group(3)
            if not _is_ip(ip):
                continue
            failed_connections.add((ip, port))
            events.failures[ip].append(stamp)
            events.users[ip].add(user or "(empty)")
        elif (match := _INVALID.search(line)) and _is_ip(match.group(2)):
            invalid.setdefault((match.group(2), match.group(3)), (stamp, match.group(1) or "(empty)"))
        elif (match := _ACCEPTED.search(line)) and _is_ip(match.group(2)):
            events.accepted[match.group(2)].append((stamp, match.group(1)))
    for (ip, port), (stamp, user) in invalid.items():
        if (ip, port) not in failed_connections:
            events.failures[ip].append(stamp)
            events.users[ip].add(user)
    return events


def _anonymous(service: str) -> str:
    if service.startswith(LOGIN_SCREENS):
        return "(login screen)"
    return "(text console)" if service == "login" else "(unknown)"


def parse_local_auth_log(lines, now: dt.datetime, hours: int = 24) -> list[LocalFailure]:
    """Failed local password attempts of the last ``hours``, oldest first (see the module docstring)."""
    since = now - dt.timedelta(hours=hours)
    pam: list[LocalFailure] = []
    reported: list[tuple[LocalFailure, int]] = []         # su / sudo's own messages: (event, attempts)
    for line in lines:
        if not ("authentication failure" in line or "FAILED SU" in line or "incorrect password attempt" in line):
            continue
        stamp = parse_log_time(line, now)
        if stamp is None or stamp < since:
            continue
        if match := _PAM_FAILURE.search(line):
            service = PAM_SERVICES.get(match.group(1), match.group(1))
            fields = dict(_PAM_FIELD.findall(match.group(2)))
            if service.startswith("sshd") or fields.get("rhost"):
                continue                                    # SSH, or another network login
            source = fields.get("ruser") or fields.get("logname") or _anonymous(service)
            pam.append(LocalFailure(stamp, service, source, fields.get("user") or "(unknown)"))
        elif match := _FAILED_SU.search(line):
            reported.append((LocalFailure(stamp, "su", match.group(2), match.group(1)), 1))
        elif match := _SUDO_INCORRECT.search(line):
            reported.append((LocalFailure(stamp, "sudo", match.group(1), match.group(1)), int(match.group(2))))
    failures = list(pam)
    used: set[int] = set()
    for event, attempts in reported:
        same = [i for i, p in enumerate(pam) if i not in used and (p.service, p.source, p.target) ==
                (event.service, event.source, event.target) and event.time - SAME_ATTEMPT <= p.time <= event.time]
        used.update(same[:attempts])
        failures.extend([event] * max(0, attempts - len(same)))
    return sorted(failures, key=lambda f: f.time)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def brute_force_sources(events: LoginEvents, attempts: int, window_minutes: int) -> dict[str, tuple[int, dt.datetime]]:
    """{ip: (most failures in any window, start of that burst)} for sources reaching the threshold."""
    return bursts(events.failures, attempts, window_minutes)


def bursts(failures: dict[str, list[dt.datetime]], attempts: int,
           window_minutes: int) -> dict[str, tuple[int, dt.datetime]]:
    """{key: (most failures in any window, start of that burst)} for keys reaching the threshold."""
    window = dt.timedelta(minutes=window_minutes)
    found = {}
    for ip, times in failures.items():
        times = sorted(times)
        best, best_start, start = 0, None, 0
        for end in range(len(times)):
            while times[end] - times[start] > window:
                start += 1
            if end - start + 1 > best:
                best, best_start = end - start + 1, times[start]
        if best >= attempts:
            found[ip] = (best, best_start)
    return found


# --------------------------------------------------------------------------- scanner

class SecurityScanner:
    def __init__(self, runner: Runner, audit: AuditService, events: SecurityEventRepository,
                 accounts: AccountReader, firewall: UfwStatusReader, *, sudo_available: Callable[[], bool],
                 thresholds: Thresholds = Thresholds(), root: Path = Path("/"), owner_uid: int = 0,
                 now: Callable[[], dt.datetime] = lambda: dt.datetime.now().astimezone()) -> None:
        self.runner = runner
        self.audit = audit
        self.events = events
        self.accounts = accounts
        self.firewall = firewall
        self.sudo_available = sudo_available
        self.thresholds = thresholds
        self.root = root
        self.owner_uid = owner_uid           # root (0); tests use a fake tree owned by the test user
        self.now = now
        self.last: ScanResult | None = None     # the latest scan, for the Dashboard's SSH tile

    def path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")

    def _read(self, absolute: str) -> str | None:
        try:
            return self.path(absolute).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    # ---- the scan

    def scan(self) -> ScanResult:
        sudo = self.sudo_available()
        notes: list[str] = []
        if not sudo:
            notes.append("sudo is not authenticated: SSH settings come from the configuration files (not 'sshd -T') "
                         "and the live firewall state is not read. Press 'a', then 'r', for a complete scan.")
        # The whole scan is inside the audit record, so a scan that fails part-way is audited as an error.
        with self.audit.record(module="security", action="security.scan", target="local host",
                               privileged=sudo) as entry:
            authlog = self._read("/var/log/auth.log")
            findings = (self._ssh_settings(sudo, notes) + self._ssh_logins(sudo, notes, authlog)
                        + self._local_logins(sudo, notes, authlog) + self._network(sudo) + self._accounts()
                        + self._kernel() + self._system())
            findings = [replace(f, remediation="") if f.severity == "PASS" else f for f in findings]
            if sudo and not self.sudo_available():
                # sudo refused a command of this scan: its credentials expired while it ran.
                sudo = False
                notes.append("sudo credentials expired during the scan, so some checks used the configuration "
                             "files. Press 'a', then 'r', for a complete scan.")
            order = {s: i for i, s in enumerate(SEVERITIES)}
            findings.sort(key=lambda f: (order[f.severity], f.category, f.check))
            result = ScanResult(tuple(findings), self.now().isoformat(timespec="seconds"), sudo, tuple(notes),
                                audit_id=entry.id)
            entry.finish_outcome(Outcome.SUCCESS, result.summary,
                                 details={"counts": result.counts, "sudo": sudo,
                                          "failed": [f.id for f in findings if f.severity == "FAIL"]})
        self.last = result
        return result

    # ---- SSH settings

    def _sshd_config(self, notes: list[str]) -> dict[str, str] | None:
        """Global settings from sshd_config and its Include files (first value wins); None if absent."""
        values: dict[str, str] = {}
        main = self.path("/etc/ssh/sshd_config")
        if not main.exists():
            return None
        self._parse_config(main, values, notes, depth=0)
        return values

    def _parse_config(self, path: Path, values: dict, notes: list[str], depth: int) -> bool:
        """Returns False once a Match block starts (later lines are not global)."""
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            notes.append(f"{self._shown(path)} could not be read ({exc.strerror}); SSH values may be incomplete "
                         "(sudo gives the effective values).")
            return True
        for line in text.splitlines():
            words = line.strip().split(None, 1)
            if not words or words[0].startswith("#"):
                continue
            key = words[0].lower()
            value = words[1].split("#")[0].strip().strip('"').lower() if len(words) > 1 else ""
            if key == "match":
                return False
            if key == "include" and depth < 3:
                for pattern in value.split():
                    pattern = pattern if pattern.startswith("/") else f"/etc/ssh/{pattern}"
                    for found in sorted(glob.glob(str(self.path(pattern)))):
                        if not self._parse_config(Path(found), values, notes, depth + 1):
                            return False
                continue
            values.setdefault(key, value.split()[0] if value else "")
        return True

    def _shown(self, path: Path) -> str:
        return "/" + str(path.relative_to(self.root)) if path.is_relative_to(self.root) else str(path)

    def _ssh_settings(self, sudo: bool, notes: list[str]) -> list[Finding]:
        values, source = None, "sshd_config"
        if sudo:
            result = self.runner.run(list(SSHD_EFFECTIVE), privileged=True, timeout=10)
            if result.ok and result.stdout.strip():
                values, source = parse_sshd_effective(result.stdout), "effective (sshd -T)"
            elif not (result.outcome is Outcome.ERROR and result.returncode is None):
                notes.append("'sshd -T' failed; SSH settings come from the configuration files.")
        if values is None:
            values = self._sshd_config(notes)
        if values is None:
            return [Finding("ssh.installed", "SSH", "OpenSSH server", "INFO", "not installed",
                            "-", "There is no SSH server, so the SSH checks do not apply.")]
        settings = {key: values.get(key, default) for key, default in SSH_DEFAULTS.items()}
        where = f" [{source}]"

        def fix(directive: str) -> str:
            return f"Add '{directive}' to {SSH_DROPIN} (or edit /etc/ssh/sshd_config), then run: {SSH_RELOAD}"
        findings = []
        root = settings["permitrootlogin"]
        severity = "PASS" if root == "no" else "FAIL" if root == "yes" else "WARN"
        findings.append(Finding("ssh.permit_root_login", "SSH", "PermitRootLogin", severity, root + where, "no",
                                "Remote root logins give an attacker full control in one step and bypass sudo's "
                                "audit trail; administrators should log in as themselves and use sudo.",
                                fix("PermitRootLogin no")))
        password = settings["passwordauthentication"]
        findings.append(Finding("ssh.password_authentication", "SSH", "PasswordAuthentication",
                                "PASS" if password == "no" else "WARN", password + where, "no",
                                "Password logins can be brute-forced; key-based logins cannot.",
                                "Install your public key first (User & Access › k), then " +
                                fix("PasswordAuthentication no")))
        empty = settings["permitemptypasswords"]
        findings.append(Finding("ssh.permit_empty_passwords", "SSH", "PermitEmptyPasswords",
                                "PASS" if empty == "no" else "FAIL", empty + where, "no",
                                "An account without a password could be logged into by anyone.",
                                fix("PermitEmptyPasswords no")))
        tries = settings["maxauthtries"]
        ok = tries.isdigit() and int(tries) <= 4
        findings.append(Finding("ssh.max_auth_tries", "SSH", "MaxAuthTries", "PASS" if ok else "WARN", tries + where,
                                "4 or fewer", "Fewer attempts per connection slow down password guessing.",
                                fix("MaxAuthTries 4")))
        x11 = settings["x11forwarding"]
        findings.append(Finding("ssh.x11_forwarding", "SSH", "X11Forwarding", "PASS" if x11 == "no" else "WARN",
                                x11 + where, "no",
                                "X11 forwarding exposes the client's display to the server; servers rarely need it.",
                                fix("X11Forwarding no")))
        return findings

    # ---- SSH login monitoring

    def _login_lines(self, sudo: bool, authlog: str | None,
                     shape: tuple[str, ...] = JOURNALCTL_SSH) -> tuple[list[str] | None, str | None, str | None]:
        """(lines, source, note). Prefers /var/log/auth.log (``authlog``, read once per scan), then the
        journal (``shape``: the SSH units, or the auth facilities), unprivileged and then with sudo."""
        if authlog is not None:
            return authlog.splitlines(), "authlog", ROTATED_NOTE
        result = self.runner.run(["journalctl", *shape], timeout=20)
        lines = result.stdout.splitlines() if result.ok else []
        if (not lines or "insufficient permissions" in result.stderr.lower()) and sudo:
            result = self.runner.run(["journalctl", *shape], privileged=True, timeout=20)
            lines = result.stdout.splitlines() if result.ok else []
        if result.ok:
            return lines, "journal", None
        what = "SSH" if shape == JOURNALCTL_SSH else "authentication"
        return None, None, (f"No {what} log could be read: /var/log/auth.log is unreadable (join the adm group) "
                            "and the journal needs the systemd-journal group or sudo.")

    def _ssh_logins(self, sudo: bool, notes: list[str], authlog: str | None) -> list[Finding]:
        lines, source, note = self._login_lines(sudo, authlog)
        if note:
            notes.append(note)
        if lines is None:
            return [Finding("ssh.logins", "SSH", "Failed SSH logins (24 h)", "INFO", "unavailable", "-",
                            "Login monitoring needs read access to the SSH log.", LOG_ACCESS_FIX)]
        now = self.now()
        events = parse_ssh_log(lines, now)
        total = sum(len(t) for t in events.failures.values())
        ranked = sorted(events.failures.items(), key=lambda item: (-len(item[1]), item[0]))
        shown = ", ".join(f"{ip} ({len(times)})" for ip, times in ranked[:3])
        findings = [Finding("ssh.failed_logins", "SSH", "Failed SSH logins (24 h)", "PASS" if total == 0 else "INFO",
                            f"{total} from {len(events.failures)} address(es)" + (f": {shown}" if shown else ""),
                            "-", f"Read from {'/var/log/auth.log' if source == 'authlog' else 'the systemd journal'}.",
                            "", source_ips=tuple(ip for ip, _ in ranked))]
        attempts, minutes = self.thresholds.failed_ssh_attempts, self.thresholds.failed_ssh_window_minutes
        bursts = brute_force_sources(events, attempts, minutes)
        # A success from a brute-force source after its burst started: possibly a guessed password.
        later = {ip: sorted({user for stamp, user in events.accepted.get(ip, ()) if stamp >= start})
                 for ip, (_, start) in bursts.items()}
        compromised = sorted(ip for ip, users in later.items() if users)
        for ip, (count, start) in sorted(bursts.items()):
            accepted = ip in compromised
            self.events.add(source=source, event_type="ssh_bruteforce_login" if accepted else "ssh_bruteforce",
                            severity="critical" if accepted else "high", event_time=start.isoformat(), src_ip=ip,
                            username=",".join(sorted(events.users[ip]))[:200], count=count,
                            message=f"{count} failed SSH logins within {minutes} min"
                                    + ("; then a successful login" if accepted else ""),
                            fingerprint=f"ssh_bruteforce:{ip}:{start.isoformat()}")
        if not bursts:
            findings.append(Finding("ssh.brute_force", "SSH", "Brute-force sources (24 h)", "PASS", "none",
                                    f"no address with {attempts}+ failures within {minutes} min",
                                    "Repeated failures from one address in a short time indicate password guessing."))
        else:
            listed = ", ".join(f"{ip} ({count} in {minutes} min)" for ip, (count, _) in sorted(bursts.items()))
            severity = "FAIL" if compromised else "WARN"
            rationale = "Repeated failures from one address in a short time indicate password guessing."
            if compromised:
                rationale = (f"After the failures, a login SUCCEEDED from {', '.join(compromised)} (users: "
                             f"{', '.join(sorted({u for ip in compromised for u in later[ip]}))}). "
                             "Treat the account as possibly compromised.")
            ips = (*compromised, *(ip for ip in sorted(bursts) if ip not in compromised))
            first = ips[0]
            findings.append(Finding("ssh.brute_force", "SSH", "Brute-force sources (24 h)", severity, listed,
                                    f"no address with {attempts}+ failures within {minutes} min", rationale,
                                    f"Block the address with 'b' (needs sudo; it runs: sudo ufw prepend deny from "
                                    f"{first}); set 'PasswordAuthentication no'; consider installing fail2ban."
                                    + (" Check the account's recent activity and change its password." if compromised
                                       else ""),
                                    source_ips=ips))
        return findings

    # ---- local login monitoring (su, sudo, console, login screen)

    def _local_logins(self, sudo: bool, notes: list[str], authlog: str | None) -> list[Finding]:
        lines, source, note = self._login_lines(sudo, authlog, JOURNALCTL_AUTH)
        if lines is not None and note and note not in notes:     # unreadable: the finding says so
            notes.append(note)
        check = "Failed local logins (24 h)"
        if lines is None:
            return [Finding("local.failed_logins", "Local", check, "INFO", "unavailable", "-",
                            "Monitoring su, sudo and console logins needs read access to the authentication log.",
                            LOG_ACCESS_FIX, blockable=False)]
        failures = parse_local_auth_log(lines, self.now())
        pairs = Counter(f.pair for f in failures)
        shown = ", ".join(f"{pair} ({n})" for pair, n in sorted(pairs.items(), key=lambda i: (-i[1], i[0]))[:3])
        by_user: dict[str, list[dt.datetime]] = defaultdict(list)
        for f in failures:
            by_user[f.source].append(f.time)
        where = "/var/log/auth.log" if source == "authlog" else "the systemd journal"
        rationale = ("Failed password attempts on this machine itself (su, sudo, the text console, the login screen), "
                     f"not over SSH. Shown as 'user -> account tried'. Read from {where}.")
        if failures:
            services = Counter(f.service for f in failures)
            rationale += " By program: " + ", ".join(f"{s} {n}" for s, n in sorted(services.items())) + "."
        remediation = ("Usually typing mistakes. If an attempt was not made by the account's owner, find out who "
                       "used it, then lock or disable it in User & Access (3): select the user and press 'l', or "
                       f"'d' to delete it. {NO_ADDRESS}") if failures else ""
        findings = [Finding("local.failed_logins", "Local", check, "INFO" if failures else "PASS",
                            f"{len(failures)} by {len(by_user)} user(s)" + (f": {shown}" if shown else ""), "-",
                            rationale, remediation, blockable=False)]
        attempts, minutes = self.thresholds.failed_ssh_attempts, self.thresholds.failed_ssh_window_minutes
        expected = f"no user with {attempts}+ failures within {minutes} min"
        why = ("Many failed password attempts by one user in a short time indicate password guessing from inside "
               "the host: a local user, or an account an attacker already controls, trying to become another "
               "user or root.")
        found = bursts(by_user, attempts, minutes)
        for user, (count, start) in sorted(found.items()):
            tried = sorted({f.target for f in failures if f.source == user})
            self.events.add(source=source, event_type="local_auth_failures", severity="medium",
                            event_time=start.isoformat(), username=user[:200], count=count,
                            message=f"{count} failed local logins within {minutes} min; accounts tried: "
                                    f"{', '.join(tried)}"[:500],
                            fingerprint=f"local_auth:{user}:{start.isoformat()}")
        check = "Repeated local failures (24 h)"
        if not found:
            findings.append(Finding("local.repeated_failures", "Local", check, "PASS", "none", expected, why,
                                    blockable=False))
            return findings
        listed = ", ".join(f"{user} ({count} in {minutes} min)" for user, (count, _) in sorted(found.items()))
        users = [u for u in sorted(found) if not u.startswith("(")]
        if users:
            first = users[0]
            remediation = (f"Check what {first} is doing (who; last {first}; ps -u {first}). If it is not explained, "
                           "lock or disable the account in User & Access (3): select it and press 'l', or 'd' to "
                           "delete it.")
        else:
            tried = sorted({f.target for f in failures if f.source in found})
            remediation = (f"Someone at this machine's console or login screen is guessing passwords (accounts "
                           f"tried: {', '.join(tried)}). Check who has physical access; lock the account in User & "
                           "Access (3) with 'l' if needed.")
        findings.append(Finding("local.repeated_failures", "Local", check, "WARN", listed, expected, why,
                                f"{remediation} {NO_ADDRESS}", blockable=False))
        return findings

    # ---- network

    def _network(self, sudo: bool) -> list[Finding]:
        findings = []
        configured = self.firewall.configured()
        self.firewall.invalidate()                     # a re-scan must see the current state
        live = self.firewall.live(sudo)
        why = "Without a host firewall, every listening service is reachable from the network."
        enable = "Enable it in the Firewall module (5) with 't' after allowing SSH."
        if live.state is not None:
            state = live.state
            findings.append(Finding("net.firewall", "Network", "Firewall (UFW)",
                                    "PASS" if state == "active" else "FAIL", f"{state} (live)", "active", why,
                                    enable))
        elif configured.state is None:
            state = None
            findings.append(Finding("net.firewall", "Network", "Firewall (UFW)", "WARN", "unknown", "active",
                                    f"{why} {configured.detail}",
                                    "Install and enable UFW: sudo apt install ufw (then use the Firewall module, 5)."))
        else:
            # Only the boot setting is known: ENABLED=no means it is off; ENABLED=yes very likely means on.
            state = "active" if configured.state == "enabled" else "inactive"
            findings.append(Finding("net.firewall", "Network", "Firewall (UFW)",
                                    "INFO" if state == "active" else "FAIL",
                                    f"{configured.state} at boot (live state not read)", "active",
                                    f"{why} Live state: {live.detail}",
                                    "Authenticate sudo ('a') and re-scan ('r') to read the live state."
                                    if state == "active" else enable))
        defaults_text = self._read("/etc/default/ufw")
        incoming = parse_defaults(defaults_text).get("incoming") if defaults_text is not None else None
        if incoming in (None, "unknown"):
            findings.append(Finding("net.default_incoming", "Network", "Default incoming policy", "INFO", "unknown",
                                    "deny", "/etc/default/ufw could not be read or has no input policy."))
        else:
            findings.append(Finding("net.default_incoming", "Network", "Default incoming policy",
                                    "PASS" if incoming in ("deny", "reject") else "FAIL", incoming, "deny",
                                    "With 'allow', the firewall only blocks what a rule denies: new services are "
                                    "exposed automatically.", "sudo ufw default deny incoming"))
        findings += self._listeners(state == "active")
        return findings

    def _listeners(self, firewall_active: bool) -> list[Finding]:
        listeners = []
        readable = False
        for name in ("tcp", "tcp6", "udp", "udp6"):
            text = self._read(f"/proc/net/{name}")
            if text is not None:
                readable = True
                listeners += parse_listeners(text, name)
        if not readable:
            return [Finding("net.listeners", "Network", "Services listening on all addresses", "INFO", "unavailable",
                            "-", "/proc/net could not be read.")]
        wildcard = sorted({(proto, port) for proto, port, any_address in listeners if any_address})
        sensitive = [(proto, port) for proto, port in wildcard if port in SENSITIVE_PORTS]
        exposed = ", ".join(f"{port}/{proto}" for proto, port in wildcard[:12]) or "none"
        if len(wildcard) > 12:
            exposed += f" +{len(wildcard) - 12} more"
        findings = [Finding("net.listeners", "Network", "Services listening on all addresses", "INFO", exposed, "-",
                            "These ports accept connections on every network interface; the firewall decides "
                            "whether they are reachable.", "Check them in System Monitoring › Connections.")]
        if not sensitive:
            findings.append(Finding("net.sensitive", "Network", "Sensitive services exposed", "PASS", "none",
                                    "none on all addresses", "Databases, file sharing and remote desktops "
                                    "should not listen on every interface."))
            return findings
        listed = ", ".join(f"{SENSITIVE_PORTS[port]} {port}/{proto}" for proto, port in sensitive)
        findings.append(Finding("net.sensitive", "Network", "Sensitive services exposed",
                                "WARN" if firewall_active else "FAIL", listed, "none on all addresses",
                                "Databases, file sharing and remote desktops listening on every interface are a common "
                                "attack target" + (" (the firewall is active, so only rules can expose them)."
                                                   if firewall_active else ", and the firewall is not active."),
                                "Bind the service to 127.0.0.1 in its configuration, or restrict it with a firewall "
                                "rule from a trusted network only."))
        return findings

    # ---- accounts and files

    def _accounts(self) -> list[Finding]:
        findings = []
        snap = self.accounts.snapshot()
        if not snap.complete:
            findings.append(Finding("acct.passwd", "Accounts", "Account database", "INFO", "; ".join(snap.errors), "-",
                                    "The account checks need /etc/passwd and /etc/group."))
        else:
            extra_root = sorted(u.name for u in snap.users if u.uid == 0 and u.name != "root")
            findings.append(Finding("acct.uid0", "Accounts", "Non-root accounts with UID 0",
                                    "FAIL" if extra_root else "PASS", ", ".join(extra_root) or "none", "none",
                                    "Any account with UID 0 is root. An extra one is a classic backdoor.",
                                    "Investigate, then remove or renumber it: sudo usermod --uid <new-uid> -- <name>"
                                    if extra_root else ""))
            interactive = sorted(u.name for u in snap.users if u.uid != 0 and not snap.is_human(u)
                                 and u.shell in snap.shells and u.shell not in NOLOGIN_SHELLS)
            findings.append(Finding("acct.system_shells", "Accounts", "System accounts with a login shell",
                                    "WARN" if interactive else "PASS", ", ".join(interactive) or "none", "none",
                                    "Service accounts never need to log in; a shell makes a stolen service account "
                                    "far more useful to an attacker.",
                                    "sudo usermod --shell /usr/sbin/nologin -- <name>" if interactive else ""))
        findings.append(self._mode("acct.passwd_mode", "/etc/passwd", "0644 root", world_read=True, missing="FAIL"))
        findings.append(self._mode("acct.shadow_mode", "/etc/shadow", "0640 root:shadow (or stricter)",
                                   world_read=False, missing="WARN"))
        findings.append(self._mode("acct.sshd_config_mode", "/etc/ssh/sshd_config", "0644 root (or stricter)",
                                   world_read=True, missing="INFO"))
        return findings

    def _mode(self, fid: str, absolute: str, expected: str, *, world_read: bool, missing: str) -> Finding:
        check = f"{absolute} permissions"
        try:
            st = os.stat(self.path(absolute), follow_symlinks=False)
        except FileNotFoundError:
            return Finding(fid, "Accounts", check, missing, "missing", expected, f"{absolute} does not exist.")
        except OSError as exc:
            return Finding(fid, "Accounts", check, "INFO", f"unreadable ({exc.strerror})", expected, "")
        mode = stat.S_IMODE(st.st_mode)
        problems = []
        if st.st_uid != self.owner_uid:
            problems.append("not owned by root")
        if mode & 0o022:
            problems.append("writable by group or others")
        if mode & 0o004 and not world_read:
            problems.append("readable by everyone")
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            problems.append("not a regular file")
        mode_wanted, owner = expected.split()[:2]
        value = f"{mode:04o} uid {st.st_uid}" + (f" ({'; '.join(problems)})" if problems else "")
        return Finding(fid, "Accounts", check, "FAIL" if problems else "PASS", value, expected,
                       "Account and SSH configuration files must only be changeable by root"
                       + ("; /etc/shadow holds password hashes and must not be world-readable." if not world_read
                          else "."),
                       f"sudo chown {owner} -- {absolute} && sudo chmod {mode_wanted} -- {absolute}"
                       if problems else "")

    # ---- kernel and system

    def _kernel(self) -> list[Finding]:
        findings = []
        for name, relative, expected, rationale in SYSCTLS:
            text = self._read(f"/proc/sys/{relative}")
            value = text.strip() if text is not None else None
            if value is None:
                findings.append(Finding(f"kernel.{name}", "Kernel", name, "INFO", "unavailable", expected,
                                        "Not readable here (container?)."))
                continue
            if value == expected:
                severity = "PASS"
            elif name in ("fs.protected_symlinks", "fs.protected_hardlinks") or (name == "kernel.randomize_va_space"
                                                                               and value == "0"):
                severity = "FAIL"
            else:
                severity = "WARN"
            if name == "net.ipv4.ip_forward" and value != expected:
                rationale += " Docker, LXD and VPNs enable it on purpose."
            findings.append(Finding(f"kernel.{name}", "Kernel", name, severity, value, expected, rationale,
                                    f"echo '{name} = {expected}' | sudo tee -a /etc/sysctl.d/99-pyoctopus.conf && "
                                    "sudo sysctl --system" if severity != "PASS" else ""))
        return findings

    def _system(self) -> list[Finding]:
        text = self._read("/sys/module/apparmor/parameters/enabled")
        if text is None:
            return [Finding("system.apparmor", "System", "AppArmor", "WARN", "not available", "enabled",
                            "AppArmor confines services so that a compromised one cannot reach the rest of the "
                            "system.", "Enable AppArmor (Ubuntu enables it by default): check the kernel command "
                            "line for apparmor=0 and install apparmor-utils.")]
        enabled = text.strip().upper() == "Y"
        return [Finding("system.apparmor", "System", "AppArmor", "PASS" if enabled else "WARN",
                        "enabled" if enabled else "disabled", "enabled",
                        "AppArmor confines services so that a compromised one cannot reach the rest of the system.",
                        "" if enabled else "Remove apparmor=0 from the kernel command line and reboot; "
                        "check with: sudo aa-status")]


def matches(finding: Finding, query: str) -> bool:
    query = query.strip().lower()
    return not query or any(query in text.lower() for text in
                            (finding.severity, finding.category, finding.check, finding.value))


__all__ = ["Finding", "LocalFailure", "ScanResult", "SecurityScanner", "brute_force_sources", "bursts", "matches",
           "parse_listeners", "parse_local_auth_log", "parse_log_time", "parse_ssh_log", "parse_sshd_effective"]
