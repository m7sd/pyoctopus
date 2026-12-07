"""Formatting helpers. Untrusted strings are sanitised and returned as rich.text.Text,
so they are neither parsed as markup nor able to send terminal escape sequences."""

from __future__ import annotations

from datetime import datetime, timezone

from rich.text import Text

from pyoctopus.core.sanitize import sanitize
from pyoctopus.services.alerts import CpuStatus

__all__ = ["sanitize"]

NA = "n/a"


def plain(value: object, style: str = "") -> Text:
    return Text(sanitize(value), style=style)


def clip(value: object, width: int, style: str = "") -> Text:
    """Sanitised text cut to ``width`` characters with "…", so one long value cannot widen a table."""
    text = sanitize(value)
    if len(text) > width:
        text = text[:max(width - 1, 0)] + "…"
    return Text(text, style=style)


def unavailable(reason: str) -> Text:
    return Text(f"Unavailable: {sanitize(reason)}", style="yellow")


def human_bytes(value: int | float | None) -> str:
    if value is None:
        return NA
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(size) < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return NA


def human_rate(value: float | None) -> str:
    return "-" if value is None else f"{human_bytes(value)}/s"


def percent(value: float | None) -> str:
    return NA if value is None else f"{value:.1f}%"


def level_style(value: float | None) -> str:
    if value is None:
        return "dim"
    if value >= 90:
        return "bold red"
    if value >= 70:
        return "yellow"
    return "green"


def bar(value: float | None, width: int = 20) -> Text:
    if value is None:
        return Text("░" * width + f"  {NA}", style="dim")
    filled = max(0, min(width, round(value / 100 * width)))
    text = Text("█" * filled, style=level_style(value))
    text.append("░" * (width - filled), style="dim")
    text.append(f" {value:5.1f}%")
    return text


CPU_LEVEL_STYLES = {
    "normal": ("Normal", "green"),
    "elevated": ("Elevated", "cyan"),
    "warning": ("WARNING", "bold yellow"),
    "critical": (" CRITICAL ", "bold white on red"),
}


def cpu_status(status: CpuStatus | None) -> Text:
    """The CPU alert level, and how long CPU has stayed above the next level while its timer runs."""
    if status is None:
        return Text("Status: measuring…", style="dim")
    label, style = CPU_LEVEL_STYLES.get(status.level, (status.level, ""))
    text = Text("Status: ", style="bold").append(label, style=style)
    if status.pending is not None:
        text.append(f"\n{status.pending_threshold:g}%+ for {status.pending_seconds:.0f} s "
                    f"({status.pending} at {status.pending_needed:g} s)", style="dim")
    return text


def duration(seconds: float | None) -> str:
    if seconds is None:
        return NA
    minutes, _ = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def local_time(iso_utc: str | None) -> str:
    """Show a stored UTC timestamp in local time: HH:MM:SS today, otherwise YYYY-MM-DD HH:MM."""
    if not iso_utc:
        return NA
    try:
        moment = datetime.strptime(iso_utc, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).astimezone()
    except ValueError:
        return iso_utc
    if moment.date() == datetime.now().astimezone().date():
        return moment.strftime("%H:%M:%S")
    return moment.strftime("%Y-%m-%d %H:%M")


def local_time_now() -> str:
    return datetime.now().astimezone().strftime("%H:%M:%S")


def epoch_time(epoch: float | None) -> str:
    if epoch is None:
        return NA
    return datetime.fromtimestamp(epoch).astimezone().strftime("%Y-%m-%d %H:%M")


OUTCOME_STYLES = {
    "success": "green", "failure": "red", "denied": "red", "error": "bold red",
    "timeout": "yellow", "cancelled": "dim", "pending": "yellow",
}
