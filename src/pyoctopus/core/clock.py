"""UTC timestamps in the single format stored in the database."""

from datetime import datetime, timezone


def utc_now_iso() -> str:
    """Return the current UTC time as ISO-8601 with millisecond precision, e.g. 2026-10-19T21:05:03.123Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
