"""Periodic background refresh for views that show live system data.

At most one collection runs per view at a time: if a tick arrives while the
previous collection is still running, the tick is skipped instead of
starting another thread. The timer is paused while the view is hidden.
Collection runs in a thread worker; results are applied on the UI thread.
A result that arrives after the view was hidden is not rendered (it is
stale by the time the view is shown again, which triggers a fresh read);
it is passed to discard() so side effects such as alert notifications are
not lost.
"""

from __future__ import annotations

import logging
from typing import Any

from textual.timer import Timer
from textual.widget import Widget
from textual.worker import Worker, WorkerState

from pyoctopus.services.alerts import AlertUpdate

log = logging.getLogger(__name__)


def notify_alerts(widget: Widget, alerts: AlertUpdate | None) -> None:
    """Pop-ups for the alert changes of one refresh; a refresh that changed nothing shows none."""
    if alerts is None:
        return
    for notice in alerts.notices:
        widget.app.notify(notice.message, title=notice.title, severity=notice.severity,  # type: ignore[arg-type]
                          timeout=notice.timeout, markup=False)
    for message in alerts.errors:
        widget.app.notify(message, title="Alert not saved", severity="error", markup=False)


class LiveRefresh:
    """Mixin for Textual widgets. Subclasses implement collect() (worker thread) and apply() (UI thread)."""

    refresh_interval: float = 2.0
    _refresh_timer: Timer | None = None
    _refresh_busy: bool = False
    _refresh_active: bool = False
    refresh_runs: int = 0

    @property
    def refresh_group(self) -> str:
        return f"refresh-{self.id}"

    @property
    def is_refreshing(self) -> bool:
        return self._refresh_active

    def start_refresh(self) -> None:
        self._refresh_active = True
        if self._refresh_timer is None:
            self._refresh_timer = self.set_interval(self.refresh_interval, self.refresh_now)
        else:
            self._refresh_timer.resume()
        self.refresh_now()

    def stop_refresh(self) -> None:
        self._refresh_active = False
        if self._refresh_timer is not None:
            self._refresh_timer.pause()

    def refresh_now(self) -> None:
        if not self._refresh_active or self._refresh_busy:
            return
        self._refresh_busy = True
        self.refresh_runs += 1
        self.run_worker(self.collect, name=self.refresh_group, group=self.refresh_group,
                        thread=True, exit_on_error=False)

    def collect(self) -> Any:
        raise NotImplementedError

    def apply(self, data: Any) -> None:
        raise NotImplementedError

    def apply_error(self, error: BaseException) -> None:
        raise NotImplementedError

    def discard(self, data: Any) -> None:
        """Called instead of apply() for a result that arrived while the view was hidden."""

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        worker = event.worker
        if worker.group != self.refresh_group:
            return
        if event.state is WorkerState.SUCCESS:
            self._refresh_busy = False
            if self._refresh_active:
                self.apply(worker.result)
            else:
                self.discard(worker.result)
        elif event.state is WorkerState.ERROR:
            self._refresh_busy = False
            log.error("Refresh of %s failed", self.id, exc_info=worker.error)
            if self._refresh_active:
                self.apply_error(worker.error)
        elif event.state is WorkerState.CANCELLED:
            self._refresh_busy = False
