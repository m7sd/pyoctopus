"""Service Management filter: plain words over every column, plus exact active:/sub:/load:/boot: tokens."""

import pytest

from pyoctopus.services.service_admin import ServiceRow
from pyoctopus.ui.screens.services import FILTER_HELP, STATE_TOKENS, filter_services, parse_service_query

SERVICES = (
    ServiceRow("logrotate.service", "loaded", "failed", "failed", "static", "Rotate log files"),
    ServiceRow("grub-initrd-fallback.service", "loaded", "inactive", "dead", "enabled", "GRUB failed boot detection"),
    ServiceRow("update-notifier-download.service", "loaded", "inactive", "dead", "static",
               "Download data for packages that failed at package install time"),
    ServiceRow("ssh.service", "loaded", "active", "running", "enabled", "OpenBSD Secure Shell server"),
    ServiceRow("snapd.service", "loaded", "active", "running", "enabled", "Snap Daemon"),
    ServiceRow("snapd.seeded.service", "loaded", "inactive", "dead", "enabled", "Wait until snapd is fully seeded"),
    ServiceRow("masked.service", "masked", "inactive", "dead", "masked", ""),
    ServiceRow("backup.service", "not-found", "inactive", "dead", "disabled", "Nightly backup: db:main"),
    ServiceRow("activating.service", "loaded", "activating", "start", "enabled", "Comes up slowly"),
)


def units(query):
    return [s.unit.removesuffix(".service") for s in filter_services(SERVICES, query)]


def test_plain_text_still_searches_every_column():
    assert units("failed") == ["logrotate", "grub-initrd-fallback", "update-notifier-download"]
    assert units("ssh") == ["ssh"] and units("SECURE SHELL") == ["ssh"]
    assert units("") == units("   ") == [s.unit.removesuffix(".service") for s in SERVICES]
    assert units("nothing-matches") == []


@pytest.mark.parametrize("query, expected", [
    ("active:failed", ["logrotate"]),                                   # the state, not the description
    ("ACTIVE:Failed", ["logrotate"]),                                   # case-insensitive
    ("sub:running", ["ssh", "snapd"]),
    ("load:masked", ["masked"]),
    ("load:not-found", ["backup"]),
    ("boot:static", ["logrotate", "update-notifier-download"]),
    ("active:activ", []),                                               # exact, not a substring
    ("active:active", ["ssh", "snapd"]),                                # not 'inactive' or 'activating'
    ("boot:enabled active:inactive", ["grub-initrd-fallback", "snapd.seeded"]),
    ("active:inactive boot:enabled", ["grub-initrd-fallback", "snapd.seeded"]),
    ("active:failed active:active", ["ssh", "snapd"]),                  # a repeated token: the last wins
])
def test_state_tokens(query, expected):
    assert units(query) == expected


@pytest.mark.parametrize("query, expected", [
    ("snap active:active", ["snapd"]),
    ("snap boot:enabled", ["snapd", "snapd.seeded"]),
    ("failed active:inactive", ["grub-initrd-fallback", "update-notifier-download"]),
    ("grub failed", ["grub-initrd-fallback"]),                          # every word must match (AND)
    ("grub ssh", []),
    ("seeded snapd boot:enabled active:inactive", ["snapd.seeded"]),
])
def test_tokens_combine_with_words(query, expected):
    assert units(query) == expected


@pytest.mark.parametrize("query, expected", [
    ("db:main", ["backup"]),                                            # unknown key: a plain word
    ("unit:ssh", []),                                                   # not a token, and no column contains it
    ("active:", []),                                                    # no value: the plain word 'active:'
    ("backup: active:inactive", ["backup"]),
    ("description:snap", []),
])
def test_unknown_prefixes_are_plain_words(query, expected):
    assert units(query) == expected


def test_parse_service_query():
    assert parse_service_query("snap Active:Active BOOT:enabled db:main") == (
        {"active": "active", "boot": "enabled"}, ("snap", "db:main"))
    assert parse_service_query("") == ({}, ())
    assert set(STATE_TOKENS) == {"active", "sub", "load", "boot"}
    assert all(f"{token}:" in FILTER_HELP for token in STATE_TOKENS)


def test_a_leading_slash_is_ignored():
    """Pressing '/' while already in the filter types a slash; '/active:failed' must still work."""
    assert units("/active:failed") == units("//active:failed") == units(" /active:failed") == ["logrotate"]
    assert units("/ssh") == ["ssh"] and units("/") == units("")
    assert units("ssh /active:active") == []                          # only the start of the text is special
