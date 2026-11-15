import pytest

from pyoctopus.core.errors import ValidationError
from pyoctopus.core.validators import (
    parse_port_spec,
    validate_gecos,
    validate_group_name,
    validate_ip_or_network,
    validate_pid,
    validate_port,
    validate_protocol,
    validate_unit_name,
    validate_username,
)


@pytest.mark.parametrize("name", ["alice", "bob_2", "_svc", "web-admin", "a", "a" * 32, "pc01$", "a" * 31 + "$"])
def test_valid_usernames(name):
    assert validate_username(name) == name


def test_username_is_trimmed():
    assert validate_username("  alice ") == "alice"


@pytest.mark.parametrize("name", [
    "", "   ", "-o", "--help", ".", "..", ".hidden", "1234", "9lives", "Alice", "root;rm -rf /",
    "a b", "al$ce", "user$$", "$", "a" * 32 + "$", "a" * 33, "über", "ali\nce", "alice\x00", "../etc", "a/b",
])
def test_invalid_usernames(name):
    with pytest.raises(ValidationError):
        validate_username(name)


def test_group_name_uses_same_rules():
    assert validate_group_name("developers") == "developers"
    with pytest.raises(ValidationError):
        validate_group_name("-g")


@pytest.mark.parametrize("value, expected", [("1", 1), ("22", 22), (" 8080 ", 8080), (65535, 65535)])
def test_valid_ports(value, expected):
    assert validate_port(value) == expected


@pytest.mark.parametrize("value", ["0", "65536", "-1", "22a", "", "1e3", "２２"])
def test_invalid_ports(value):
    with pytest.raises(ValidationError):
        validate_port(value)


def test_protocol():
    assert validate_protocol("TCP") == "tcp"
    with pytest.raises(ValidationError):
        validate_protocol("icmp")


@pytest.mark.parametrize("spec, expected", [
    ("22", (22, None)), ("8080/tcp", (8080, "tcp")), ("53/UDP", (53, "udp")),
])
def test_parse_port_spec(spec, expected):
    assert parse_port_spec(spec) == expected


@pytest.mark.parametrize("spec", ["", "/tcp", "22/", "22/icmp", "22/tcp/x", "70000/tcp"])
def test_parse_port_spec_rejects(spec):
    with pytest.raises(ValidationError):
        parse_port_spec(spec)


@pytest.mark.parametrize("value, expected", [
    ("192.168.1.10", "192.168.1.10"),
    ("10.0.0.0/8", "10.0.0.0/8"),
    ("10.1.2.3/8", "10.0.0.0/8"),
    ("2001:db8::1", "2001:db8::1"),
    ("2001:DB8::/32", "2001:db8::/32"),
])
def test_valid_ip(value, expected):
    assert validate_ip_or_network(value) == expected


@pytest.mark.parametrize("value", ["", "999.1.1.1", "1.2.3", "10.0.0.0/33", "any", "1.2.3.4; reboot"])
def test_invalid_ip(value):
    with pytest.raises(ValidationError):
        validate_ip_or_network(value)


@pytest.mark.parametrize("value, expected", [
    ("ssh", "ssh.service"),
    ("nginx.service", "nginx.service"),
    ("getty@tty1.service", "getty@tty1.service"),
    ("apt-daily.timer", "apt-daily.timer"),
])
def test_valid_unit_names(value, expected):
    assert validate_unit_name(value) == expected


@pytest.mark.parametrize("value", ["", "-x", "--all", "ssh service", "a;b", "../../etc/passwd", "x" * 251])
def test_invalid_unit_names(value):
    with pytest.raises(ValidationError):
        validate_unit_name(value)


def test_pid():
    assert validate_pid("42") == 42
    for bad in ("0", "-5", "abc", "", "４２"):
        with pytest.raises(ValidationError):
            validate_pid(bad)


# ---- comment (GECOS) field, Stage 4.1

@pytest.mark.parametrize("value,expected", [
    ("Alice Smith", "Alice Smith"), ("  Bob  ", "Bob"), ("", ""), ("Zoë O'Brien (Ops)", "Zoë O'Brien (Ops)"),
    ("x" * 64, "x" * 64),
])
def test_valid_gecos(value, expected):
    assert validate_gecos(value) == expected


@pytest.mark.parametrize("value", [
    "a:b", "Smith,Room 1", "key=value", "line\nbreak", "tab\there", "esc\x1b[31m", "rtl\u202eevil", "x" * 65, None, 3,
])
def test_invalid_gecos(value):
    with pytest.raises(ValidationError):
        validate_gecos(value)
