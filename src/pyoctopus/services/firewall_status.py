"""Read-only UFW status for the dashboard. Firewall changes belong to the Firewall module (module 5).

Two different facts are reported separately:

* configured state: ``ENABLED=`` in /etc/ufw/ufw.conf (world-readable), i.e.
  whether UFW is set to start at boot. Needs no privileges.
* live state: the first line of ``ufw status``, i.e. whether the firewall is
  running now. ``ufw`` requires root, so it is queried only when sudo
  credentials are already cached; PyOctopus never prompts for it.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pyoctopus.core.results import Outcome
from pyoctopus.core.runner import Runner

UFW_CONF = Path("/etc/ufw/ufw.conf")
LIVE_CACHE_SECONDS = 30.0
_STATUS_LINE = re.compile(r"^Status:\s*(active|inactive)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class FirewallState:
    state: str | None        # configured: "enabled"/"disabled"; live: "active"/"inactive"; None = unavailable
    detail: str


def parse_ufw_conf(text: str) -> str | None:
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key.strip() == "ENABLED":
            value = value.strip().strip('"').strip("'").lower()
            return {"yes": "enabled", "no": "disabled"}.get(value)
    return None


def parse_ufw_status(text: str) -> str | None:
    match = _STATUS_LINE.search(text)
    return match.group(1) if match else None


class UfwStatusReader:
    def __init__(self, runner: Runner, conf_path: Path = UFW_CONF, *,
                 cache_seconds: float = LIVE_CACHE_SECONDS, clock: Callable[[], float] = time.monotonic) -> None:
        self.runner = runner
        self.conf_path = conf_path
        self.cache_seconds = cache_seconds
        self._clock = clock
        # Reentrant: when sudo refuses the 'ufw status' run inside live(), the runner's sudo-refused
        # listener marks sudo as expired, which invalidates this cache on the same thread.
        self._lock = threading.RLock()
        self._live_cache: tuple[float, FirewallState] | None = None

    def configured(self) -> FirewallState:
        try:
            text = self.conf_path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return FirewallState(None, f"UFW is not installed ({self.conf_path} not found).")
        except OSError as exc:
            return FirewallState(None, f"Cannot read {self.conf_path}: {exc.strerror or exc}")
        state = parse_ufw_conf(text)
        if state is None:
            return FirewallState(None, f"No valid ENABLED= setting in {self.conf_path}.")
        return FirewallState(state, f"Set to {'start' if state == 'enabled' else 'stay off'} at boot (ufw.conf).")

    def invalidate(self) -> None:
        with self._lock:
            self._live_cache = None

    def live(self, sudo_available: bool) -> FirewallState:
        if not sudo_available:
            return FirewallState(None, "Live status needs sudo authentication (press 'a').")
        with self._lock:
            now = self._clock()
            if self._live_cache and now - self._live_cache[0] < self.cache_seconds:
                return self._live_cache[1]
            state = self._query_live()
            self._live_cache = (now, state)
            return state

    def _query_live(self) -> FirewallState:
        result = self.runner.run(["ufw", "status"], privileged=True, timeout=10)
        if result.ok:
            state = parse_ufw_status(result.stdout)
            if state is None:
                return FirewallState(None, "Unexpected output from 'ufw status'.")
            return FirewallState(state, "Reported by 'ufw status'.")
        reasons = {
            Outcome.DENIED: "sudo refused 'ufw status' (authentication expired or not permitted).",
            Outcome.TIMEOUT: "'ufw status' timed out.",
        }
        if result.outcome in reasons:
            return FirewallState(None, reasons[result.outcome])
        message = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
        return FirewallState(None, f"'ufw status' failed: {message}")
