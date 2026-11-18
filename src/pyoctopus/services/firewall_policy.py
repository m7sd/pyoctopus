"""UFW rules and the anti-lockout policy (Firewall Management, Stage 6.1). Pure: no I/O.

Parsed sources (all text, C locale):

* ``ufw status numbered``: the running rules, e.g. ``[ 2] 22/tcp (v6)   ALLOW IN   Anywhere (v6)``;
* ``ufw show added``: the rules in command form, which is the only listing while UFW is inactive;
* /etc/default/ufw: the default policies (DEFAULT_INPUT_POLICY="DROP" …), world-readable;
* ``sshd -T``: the port(s) sshd listens on (``port 22`` lines), so anti-lockout is not hard-wired to 22.

Anti-lockout:

* enabling an inactive firewall whose default for incoming traffic is deny/reject, while no rule
  allows the SSH port(s), is allowed but carries a HIGH RISK warning: new SSH connections would be
  blocked (existing ones normally survive);
* while UFW is active, deleting the last rule that allows incoming SSH for IPv4 (or for IPv6) is
  refused, because remote administrators on that address family would be locked out.

A rule "allows SSH" when its action is ALLOW or LIMIT for incoming traffic and its destination is
the OpenSSH application profile, Anywhere, or a TCP (or unqualified) port list/range that includes
an SSH port, from any source.

Blocking one address (Security, Stage 7.2) uses ``ufw prepend deny from ADDRESS``: ufw puts the rule
first among the rules of its address family, so it wins over every allow rule, including SSH. The
address PyOctopus's own SSH session comes from is refused (it would cut the session), as are
duplicates and IPv6 addresses while ufw's IPv6 support is off.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass

from pyoctopus.services.account_policy import Decision

DEFAULT_SSH_PORTS = (22,)
_NUMBERED = re.compile(r"^\[\s*(\d+)\]\s+(.*)$")
_V6 = " (v6)"


@dataclass(frozen=True)
class RuleSpec:
    """A rule as PyOctopus adds it: ACTION PORT/PROTO [from SOURCE]."""

    action: str            # allow | deny | limit
    port: int
    proto: str             # tcp | udp
    source: str | None = None

    @property
    def argv(self) -> tuple[str, ...]:
        if self.source is None:
            return ("ufw", self.action, f"{self.port}/{self.proto}")
        return ("ufw", self.action, "from", self.source, "to", "any", "port", str(self.port), "proto", self.proto)

    @property
    def text(self) -> str:
        where = f" from {self.source}" if self.source else ""
        return f"{self.action} {self.port}/{self.proto}{where}"

    def key(self) -> tuple:
        return (self.action.upper(), str(self.port), self.proto, self.source)


@dataclass(frozen=True)
class BlockSpec:
    """Deny every incoming connection from one host, ahead of all other rules of its family."""

    address: str           # canonical single address (validate_block_address)

    @property
    def argv(self) -> tuple[str, ...]:
        return ("ufw", "prepend", "deny", "from", self.address)

    @property
    def text(self) -> str:
        return f"deny from {self.address}"

    @property
    def v6(self) -> bool:
        return ":" in self.address

    def blocked_by(self, rule: Rule) -> bool:
        """An existing DENY/REJECT of all incoming traffic from exactly this address."""
        return (rule.action in ("DENY", "REJECT") and rule.direction in ("IN", "")
                and rule.target() == (None, None, None) and rule.source.replace(_V6, "").strip() == self.address)


@dataclass(frozen=True)
class Rule:
    """One existing rule. ``number`` is None for rules from 'ufw show added' (inactive firewall)."""

    number: int | None
    to: str                # e.g. "22/tcp", "OpenSSH", "Anywhere", "80,443/tcp", "22/tcp (v6)"
    action: str            # ALLOW, DENY, REJECT, LIMIT
    direction: str         # IN, OUT, FWD or ""
    source: str            # "Anywhere", "10.0.0.0/8", "Anywhere (v6)" …
    comment: str = ""

    @property
    def v6(self) -> bool:
        return _V6 in self.to or _V6 in self.source or ":" in self.source

    @property
    def text(self) -> str:
        return f"{self.to} {self.action} {self.direction} {self.source}".replace("  ", " ").strip()

    def target(self) -> tuple[str | None, str | None, str | None]:
        """(ports, proto, app) of the destination; ports like '22', '80,443', '20:25' or None for Anywhere."""
        to = self.to.replace(_V6, "").split(" on ")[0].strip()
        if to == "Anywhere":
            return None, None, None
        port, sep, proto = to.partition("/")
        if re.fullmatch(r"[0-9,:]+", port):
            return port, proto if sep else None, None
        return None, None, to                        # an application profile, e.g. OpenSSH

    def key(self) -> tuple:
        ports, proto, app = self.target()
        source = self.source.replace(_V6, "").strip()
        return (self.action, ports or app or "any", proto, None if source == "Anywhere" else source)

    def allows_ssh(self, ssh_ports: tuple[int, ...]) -> bool:
        if self.action not in ("ALLOW", "LIMIT") or self.direction not in ("IN", ""):
            return False
        ports, proto, app = self.target()
        if app is not None:
            return app == "OpenSSH"
        if ports is None:
            return True                              # Anywhere: every port, SSH included
        if proto not in (None, "tcp"):
            return False
        return any(_port_in(spec, port) for spec in ports.split(",") for port in ssh_ports)


def _port_in(spec: str, port: int) -> bool:
    low, sep, high = spec.partition(":")
    if not low.isdigit() or (sep and not high.isdigit()):
        return False
    return int(low) <= port <= int(high) if sep else int(low) == port


# --------------------------------------------------------------------------- parsers

def parse_status(text: str) -> tuple[str | None, list[Rule]]:
    """``ufw status numbered`` -> (active|inactive|None, rules)."""
    state = None
    rules = []
    for line in text.splitlines():
        if line.startswith("Status:"):
            state = line.split(":", 1)[1].strip() or None
            continue
        match = _NUMBERED.match(line.strip())
        if not match:
            continue
        number, rest = int(match.group(1)), match.group(2)
        columns = re.split(r"\s{2,}", rest.strip())
        if len(columns) < 3:
            continue
        action, _, direction = columns[1].partition(" ")
        comment = ""
        source = columns[2]
        if "#" in source:
            source, comment = (part.strip() for part in source.split("#", 1))
        elif len(columns) > 3 and columns[3].startswith("#"):
            comment = columns[3][1:].strip()
        rules.append(Rule(number, columns[0], action.upper(), direction.upper(), source, comment))
    return state, rules


def parse_show_added(text: str) -> list[Rule]:
    """``ufw show added`` lines (ufw allow 22/tcp, ufw allow from X to any port P proto T, ufw allow OpenSSH …)."""
    rules = []
    for line in text.splitlines():
        words = line.split()
        if len(words) < 3 or words[0] != "ufw" or words[1] not in ("allow", "deny", "reject", "limit"):
            continue
        action, rest = words[1].upper(), words[2:]
        direction = "IN"
        if rest and rest[0] in ("in", "out"):
            direction, rest = rest[0].upper(), rest[1:]
        source, to, proto = "Anywhere", None, None
        if rest and rest[0] == "from":
            source = rest[1] if len(rest) > 1 and rest[1] != "any" else "Anywhere"
            tail = rest[2:]
            port = tail[tail.index("port") + 1] if "port" in tail and tail.index("port") + 1 < len(tail) else None
            proto = tail[tail.index("proto") + 1] if "proto" in tail and tail.index("proto") + 1 < len(tail) else None
            app = tail[tail.index("app") + 1] if "app" in tail and tail.index("app") + 1 < len(tail) else None
            to = app or (f"{port}/{proto}" if port and proto else port) or "Anywhere"
        elif rest:
            to = rest[0]
        if to is None:
            continue
        rules.append(Rule(None, to, action, direction, source))
    return rules


def parse_defaults(text: str) -> dict[str, str]:
    """/etc/default/ufw -> {"incoming": "deny", "outgoing": "allow", "routed": "deny"}."""
    names = {"DEFAULT_INPUT_POLICY": "incoming", "DEFAULT_OUTPUT_POLICY": "outgoing", "DEFAULT_FORWARD_POLICY": "routed"}
    words = {"DROP": "deny", "REJECT": "reject", "ACCEPT": "allow"}
    defaults = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        value = value.strip().strip('"').strip("'")
        if sep and key in names:
            defaults[names[key]] = words.get(value.upper(), "unknown")
        elif sep and key == "IPV6":
            defaults["ipv6"] = "no" if value.lower() == "no" else "yes"
    return defaults


def parse_ssh_ports(text: str) -> tuple[int, ...]:
    ports = []
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if key.lower() == "port" and value.strip().isdigit():
            ports.append(int(value.strip()))
    return tuple(sorted(set(ports)))


# --------------------------------------------------------------------------- decisions

def ssh_rules(rules: list[Rule], ssh_ports: tuple[int, ...], v6: bool) -> list[Rule]:
    return [r for r in rules if r.allows_ssh(ssh_ports) and r.v6 == v6]


def check_enable(active: bool, rules: list[Rule], defaults: dict, ssh_ports: tuple[int, ...] | None) -> Decision:
    if active:
        return Decision.refuse("The firewall is already active.")
    warnings = []
    blocks = defaults.get("incoming", "deny") in ("deny", "reject", "unknown")
    if ssh_ports is None:
        warnings.append("The SSH port could not be read (sshd -T); port 22 is assumed.")
        ssh_ports = DEFAULT_SSH_PORTS
    if ssh_ports and blocks and not ssh_rules(rules, ssh_ports, v6=False):
        ports = ", ".join(map(str, ssh_ports))
        warnings.insert(0, f"HIGH RISK: no rule allows SSH (port {ports}/tcp or OpenSSH) and incoming traffic "
                           f"is denied by default. Enabling the firewall will block NEW SSH connections, which can "
                           f"lock you out of a remote server. Add 'allow {ssh_ports[0]}/tcp' first.")
    warnings.append(f"Default policy: incoming {defaults.get('incoming', 'unknown')}, outgoing "
                    f"{defaults.get('outgoing', 'unknown')}.")
    return Decision(True, warnings=tuple(warnings))


def check_disable(active: bool) -> Decision:
    if not active:
        return Decision.refuse("The firewall is already inactive.")
    return Decision(True, warnings=("Disabling the firewall stops filtering: every port with a listening service "
                                    "becomes reachable from the network. It also stays off after a reboot.",))


def check_add(spec: RuleSpec, rules: list[Rule], ssh_ports: tuple[int, ...]) -> Decision:
    if any(r.key() == spec.key() for r in rules):
        return Decision.refuse(f"A rule '{spec.text}' already exists.")
    warnings = []
    if spec.action == "deny" and spec.port in ssh_ports and spec.proto == "tcp":
        warnings.append(f"HIGH RISK: this denies the SSH port {spec.port}. UFW applies the first matching rule, so "
                        "it blocks SSH for matching sources unless an allow rule comes before it.")
    if spec.action == "limit":
        warnings.append("limit allows the port but blocks an address after 6 connections within 30 seconds.")
    if spec.source is None:
        warnings.append("Without a source the rule applies to every address (IPv4 and IPv6).")
    return Decision(True, warnings=tuple(warnings))


def check_delete(rule: Rule | None, number: int, active: bool, rules: list[Rule],
                 ssh_ports: tuple[int, ...]) -> Decision:
    if not active:
        return Decision.refuse("Rules are numbered only while the firewall is active; enable it first.")
    if rule is None:
        return Decision.refuse(f"There is no rule number {number}.")
    if rule.allows_ssh(ssh_ports):
        remaining = [r for r in ssh_rules(rules, ssh_ports, rule.v6) if r.number != rule.number]
        if not remaining:
            family = "IPv6" if rule.v6 else "IPv4"
            return Decision.refuse(f"Rule {number} is the last rule allowing SSH over {family} while the firewall is "
                                   "active; deleting it would lock out remote administrators. Add another SSH rule "
                                   "first, or work from the console.")
    warnings = []
    if rule.allows_ssh(ssh_ports):
        warnings.append("This rule allows SSH; other rules still allow it, so access is kept.")
    return Decision(True, warnings=tuple(warnings))


# --------------------------------------------------------------------------- blocking one address

# Local networks (RFC 1918, carrier-grade NAT, link-local, unique-local): blocking one often hits a
# gateway or a colleague. Not ipaddress.is_private, which also covers the documentation ranges.
LOCAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"))


def ssh_client_addresses(environ: Mapping[str, str]) -> tuple[str, ...]:
    """The client address of the SSH session PyOctopus runs in, from SSH_CONNECTION / SSH_CLIENT
    ("CLIENT_IP CLIENT_PORT …"); an IPv4-mapped IPv6 address also yields its IPv4 form."""
    found: list[str] = []
    for name in ("SSH_CONNECTION", "SSH_CLIENT"):
        words = environ.get(name, "").split()
        if not words:
            continue
        try:
            address = ipaddress.ip_address(words[0].split("%")[0])
        except ValueError:
            continue
        for text in (str(address), str(getattr(address, "ipv4_mapped", None) or "")):
            if text and text not in found:
                found.append(text)
    return tuple(found)


def check_block(spec: BlockSpec, rules: list[Rule], *, active: bool, protected: tuple[str, ...],
                ipv6_enabled: bool = True, logged_in: tuple[str, ...] = ()) -> Decision:
    """``protected``: this session's SSH client address(es); ``logged_in``: users logged in from the address."""
    if spec.address in protected:
        return Decision.refuse(f"{spec.address} is the address of your own SSH connection (SSH_CONNECTION). "
                               "Blocking it would lock you out: this session survives, but every new SSH "
                               "connection from it would be refused. Use the console or another address.")
    if spec.v6 and not ipv6_enabled:
        return Decision.refuse("IPv6 support is off in /etc/default/ufw (IPV6=no), so ufw cannot add an IPv6 rule.")
    existing = next((r for r in rules if spec.blocked_by(r)), None)
    if existing is not None:
        return Decision.refuse(f"{spec.address} is already blocked (rule '{existing.text}').")
    family = "IPv6" if spec.v6 else "IPv4"
    warnings = [f"The rule goes first among the {family} rules, so it blocks every port from {spec.address}, "
                "SSH included, ahead of any allow rule."]
    if logged_in:
        warnings.insert(0, f"Logged in from {spec.address} now: {', '.join(logged_in)}. New connections are "
                           "blocked; an established session may stay open until it disconnects.")
    address = ipaddress.ip_address(spec.address)
    if any(address.version == network.version and address in network for network in LOCAL_NETWORKS):
        warnings.append(f"{spec.address} is a private address (a local network); make sure it is not a "
                        "gateway, another administrator or a service this host relies on.")
    if not active:
        warnings.append("UFW is inactive: the rule is saved and takes effect when the firewall is enabled.")
    return Decision(True, warnings=tuple(warnings))
