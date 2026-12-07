"""Application settings: file locations, timeouts and detection thresholds.

Paths follow the XDG Base Directory convention so that PyOctopus never needs
write access outside the invoking user's home directory.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _xdg_dir(env_var: str, default: str) -> Path:
    value = os.environ.get(env_var, "").strip()
    if value and os.path.isabs(value):
        return Path(value)
    return Path.home() / default


@dataclass(frozen=True)
class Thresholds:
    failed_ssh_attempts: int = 5
    failed_ssh_window_minutes: int = 10
    # CPU levels (services/alerts.py): elevated is informational; warning and critical need the
    # value to stay at or above the level for the given number of seconds.
    cpu_elevated_percent: float = 70.0
    cpu_warning_percent: float = 75.0
    cpu_warning_seconds: float = 30.0
    cpu_critical_percent: float = 90.0
    cpu_critical_seconds: float = 15.0
    memory_percent_alert: float = 60.0
    disk_percent_alert: float = 60.0
    # Dashboard health only: memory or / this full is close to exhaustion (services/health.py).
    memory_percent_critical: float = 95.0
    disk_percent_critical: float = 95.0


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    state_dir: Path
    db_path: Path
    log_path: Path
    reports_dir: Path
    command_timeout: float = 15.0
    privileged_timeout: float = 60.0
    refresh_interval: float = 2.0
    debug: bool = False
    thresholds: Thresholds = field(default_factory=Thresholds)

    @classmethod
    def from_environment(cls, db_path: Path | None = None, debug: bool = False) -> Settings:
        data_dir = _xdg_dir("XDG_DATA_HOME", ".local/share") / "pyoctopus"
        state_dir = _xdg_dir("XDG_STATE_HOME", ".local/state") / "pyoctopus"
        return cls(
            data_dir=data_dir,
            state_dir=state_dir,
            db_path=Path(db_path) if db_path else data_dir / "pyoctopus.db",
            log_path=state_dir / "pyoctopus.log",
            reports_dir=data_dir / "reports",
            debug=debug,
        )
