"""Read-only systemd service overview for the dashboard. Service management belongs to its own stage.

One unprivileged command is run, through the central runner:

    systemctl list-units --type=service --state=running,failed --no-legend --no-pager --plain

It lists only units whose state is running or failed, as ``UNIT LOAD ACTIVE SUB DESCRIPTION``.
Older systemd versions put a "●" marker before failed units; the parser accepts both forms.
The result is cached for 10 s because the dashboard refreshes every 2 s.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from pyoctopus.core.results import Outcome
from pyoctopus.core.runner import Runner

LIST_COMMAND = ("systemctl", "list-units", "--type=service", "--state=running,failed",
                "--no-legend", "--no-pager", "--plain")
CACHE_SECONDS = 10.0
_MARKERS = {"●", "*", "×", "○"}


@dataclass(frozen=True)
class ServiceOverview:
    running: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    error: str | None = None          # set when the overview could not be read; counts are then unknown

    @property
    def running_count(self) -> int | None:
        return None if self.error else len(self.running)

    @property
    def failed_count(self) -> int | None:
        return None if self.error else len(self.failed)


def parse_list_units(text: str) -> ServiceOverview:
    """Split ``systemctl list-units --plain --no-legend`` output into running and failed services."""
    running, failed = [], []
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] in _MARKERS:
            fields = fields[1:]
        if len(fields) < 4 or not fields[0].endswith(".service"):
            continue
        unit, _load, active, sub = fields[:4]
        if active == "failed":
            failed.append(unit)
        elif sub == "running":
            running.append(unit)
    return ServiceOverview(tuple(running), tuple(failed))


class ServiceStatusReader:
    def __init__(self, runner: Runner, *, cache_seconds: float = CACHE_SECONDS,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.runner = runner
        self.cache_seconds = cache_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: tuple[float, ServiceOverview] | None = None

    def overview(self) -> ServiceOverview:
        with self._lock:
            now = self._clock()
            if self._cache and now - self._cache[0] < self.cache_seconds:
                return self._cache[1]
            result = self._read()
            self._cache = (now, result)
            return result

    def _read(self) -> ServiceOverview:
        result = self.runner.run(list(LIST_COMMAND), timeout=5)
        if result.ok:
            return parse_list_units(result.stdout)
        if result.outcome is Outcome.TIMEOUT:
            return ServiceOverview(error="'systemctl list-units' timed out.")
        message = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
        if "not been booted with systemd" in message or "Failed to connect to bus" in message:
            return ServiceOverview(error="systemd is not running on this system (container or chroot?).")
        return ServiceOverview(error=f"Service list unavailable: {message.splitlines()[0]}")
