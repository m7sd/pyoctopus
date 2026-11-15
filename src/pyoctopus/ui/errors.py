"""Keep unexpected errors inside the UI instead of crashing the terminal session."""

from __future__ import annotations

import functools
import inspect
import logging
from collections.abc import Callable
from typing import Any

from pyoctopus.core.errors import PyOctopusError
from pyoctopus.core.results import ActionResult
from pyoctopus.ui.widgets.dialogs import ErrorDialog

log = logging.getLogger(__name__)


def _report(app: Any, exc: BaseException) -> None:
    if isinstance(exc, PyOctopusError):
        app.notify(str(exc), title="Not completed", severity="error", markup=False)
        return
    log.exception("Unexpected error in UI handler")
    app.push_screen(ErrorDialog("Unexpected error",
                                f"{type(exc).__name__}: {exc}\n\nDetails were written to the diagnostic log."))


def guarded(handler: Callable) -> Callable:
    """Decorate a widget/app handler so expected errors become notifications and others a dialog."""
    if inspect.iscoroutinefunction(handler):
        @functools.wraps(handler)
        async def async_wrapper(self, *args, **kwargs):
            try:
                return await handler(self, *args, **kwargs)
            except Exception as exc:
                _report(self.app, exc)
        return async_wrapper

    @functools.wraps(handler)
    def wrapper(self, *args, **kwargs):
        try:
            return handler(self, *args, **kwargs)
        except Exception as exc:
            _report(self.app, exc)
    return wrapper


def notify_result(app: Any, result: ActionResult) -> None:
    app.notify(result.message, title="Done" if result.ok else "Failed",
               severity="information" if result.ok else "error", markup=False)
