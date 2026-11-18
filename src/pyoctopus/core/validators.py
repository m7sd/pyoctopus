"""Input validation performed before any value reaches a Linux command.

Every validator either returns a normalised value or raises ValidationError.
Rules are deliberately stricter than the underlying tools: rejecting an
unusual but technically legal value is safer than passing an unexpected
option or path to a privileged command.
"""

from __future__ import annotations

import ipaddress
import re

from pyoctopus.core.errors import ValidationError

# POSIX/Debian account names: ^[a-z_][a-z0-9_-]*\$?$ (one trailing '$' is allowed for Samba machine
# accounts, as useradd accepts), at most 32 characters (useradd's maximum).
_ACCOUNT_NAME = re.compile(r"[a-z_][a-z0-9_-]*\$?")
MAX_ACCOUNT_NAME = 32
_UNIT_NAME = re.compile(r"[A-Za-z0-9_.:@\\-]{1,250}")
_ASCII_DIGITS = re.compile(r"[0-9]{1,10}")
_UNIT_SUFFIXES = (".service", ".socket", ".timer", ".target", ".mount", ".path")
PROTOCOLS = ("tcp", "udp")
MAX_GECOS_LENGTH = 64


def _account_name(value: str, kind: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{kind} must be text.")
    name = value.strip()
    if not name:
        raise ValidationError(f"{kind} cannot be empty.")
    if len(name) > MAX_ACCOUNT_NAME or not _ACCOUNT_NAME.fullmatch(name):
        raise ValidationError(
            f"Invalid {kind.lower()} '{name}': use 1-32 lowercase letters, digits, '_' or '-', "
            "starting with a letter or '_' (one trailing '$' is allowed)."
        )
    return name


def validate_username(value: str) -> str:
    return _account_name(value, "Username")


def validate_group_name(value: str) -> str:
    return _account_name(value, "Group name")


def validate_gecos(value: str) -> str:
    """The comment (GECOS) field: printable text without the passwd/GECOS separators.

    ':' would break /etc/passwd, ',' separates GECOS sub-fields, and '=' is rejected by chfn.
    An empty comment is allowed (it clears the field).
    """
    if not isinstance(value, str):
        raise ValidationError("Comment must be text.")
    text = value.strip()
    if len(text) > MAX_GECOS_LENGTH:
        raise ValidationError(f"Comment is too long: at most {MAX_GECOS_LENGTH} characters.")
    if not text.isprintable() or any(ch in text for ch in ":,="):
        raise ValidationError("Comment may not contain ':', ',', '=' or control characters.")
    return text


def validate_port(value: str | int) -> int:
    text = str(value).strip()
    if not _ASCII_DIGITS.fullmatch(text):
        raise ValidationError(f"Invalid port '{text}': must be a number between 1 and 65535.")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValidationError(f"Invalid port {port}: must be between 1 and 65535.")
    return port


def validate_protocol(value: str) -> str:
    proto = str(value).strip().lower()
    if proto not in PROTOCOLS:
        raise ValidationError(f"Invalid protocol '{value}': use tcp or udp.")
    return proto


def parse_port_spec(value: str) -> tuple[int, str | None]:
    """Parse '22', '8080/tcp' or '53/udp' into (port, protocol-or-None)."""
    text = str(value).strip().lower()
    if not text:
        raise ValidationError("Port cannot be empty.")
    port_text, sep, proto_text = text.partition("/")
    port = validate_port(port_text)
    if not sep:
        return port, None
    return port, validate_protocol(proto_text)


def validate_ip_or_network(value: str) -> str:
    """Return a canonical IPv4/IPv6 address or CIDR network string."""
    text = str(value).strip()
    if not text:
        raise ValidationError("IP address cannot be empty.")
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValidationError(f"Invalid IP address or network '{text}'.") from None


FIREWALL_ACTIONS = ("allow", "deny", "limit")
MAX_RULE_NUMBER = 9999


def validate_firewall_action(value: str) -> str:
    action = str(value).strip().lower()
    if action not in FIREWALL_ACTIONS:
        raise ValidationError(f"Invalid firewall action '{value}': use allow, deny or limit.")
    return action


def validate_rule_number(value: str | int) -> int:
    text = str(value).strip()
    if not _ASCII_DIGITS.fullmatch(text) or not 1 <= int(text) <= MAX_RULE_NUMBER:
        raise ValidationError(f"Invalid rule number '{text}': must be between 1 and {MAX_RULE_NUMBER}.")
    return int(text)


def validate_firewall_source(value: str) -> str:
    """A source address or network for a rule: canonical form, never 'everywhere' (omit the source instead)."""
    source = validate_ip_or_network(value)
    if source in ("0.0.0.0/0", "::/0"):
        raise ValidationError("A source of 0.0.0.0/0 or ::/0 means anywhere; leave the source empty instead.")
    return source


def validate_block_address(value: str) -> str:
    """One host address to block (Security, Stage 7.2): canonical IPv4/IPv6, never a network, a wildcard,
    loopback, the unspecified address, multicast, an IPv4-mapped IPv6 address or a scoped (%eth0) address."""
    text = str(value).strip()
    if not text:
        raise ValidationError("IP address cannot be empty.")
    if "/" in text:
        raise ValidationError(f"'{text}' is a network; enter a single IP address.")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise ValidationError(f"Invalid IP address '{text}'.") from None
    if isinstance(address, ipaddress.IPv6Address) and (address.scope_id or address.ipv4_mapped):
        raise ValidationError(f"'{text}' is a scoped or IPv4-mapped address; enter the plain address.")
    if address.is_loopback:
        raise ValidationError(f"{address} is a loopback address (this machine); it cannot be blocked.")
    if address.is_unspecified:
        raise ValidationError(f"{address} means every address; it cannot be blocked.")
    if address.is_multicast:
        raise ValidationError(f"{address} is a multicast address, not a host.")
    return str(address)


def validate_unit_name(value: str) -> str:
    """Validate a systemd unit name, adding '.service' when no unit type is given."""
    text = str(value).strip()
    if not text:
        raise ValidationError("Service name cannot be empty.")
    if text.startswith("-") or not _UNIT_NAME.fullmatch(text):
        raise ValidationError(f"Invalid service name '{text}'.")
    if not text.endswith(_UNIT_SUFFIXES):
        text += ".service"
    return text


# A service unit: NAME.service or NAME@INSTANCE.service (systemd escapes such as \x2d allowed).
# No wildcards, paths or option-like names; a bare template (NAME@.service) is refused, because
# commands act on instances. At most 255 characters (systemd's limit).
_SERVICE_UNIT = re.compile(r"[A-Za-z0-9_.:\\-]+(?:@[A-Za-z0-9_.:\\-]+)?\.service")


def validate_service_unit(value: str) -> str:
    """Validate a systemd service unit name for systemctl (exactly, without adding a suffix)."""
    if not isinstance(value, str):
        raise ValidationError("Service name must be text.")
    if (not value or len(value) > 255 or value.startswith(("-", ".", "@")) or ".." in value
            or not _SERVICE_UNIT.fullmatch(value)):
        raise ValidationError(f"Invalid service unit '{value}': expected NAME.service or NAME@INSTANCE.service.")
    return value


def validate_pid(value: str | int) -> int:
    text = str(value).strip()
    if not _ASCII_DIGITS.fullmatch(text) or int(text) < 1:
        raise ValidationError(f"Invalid process ID '{text}'.")
    return int(text)
