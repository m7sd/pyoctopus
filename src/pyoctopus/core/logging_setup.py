"""Diagnostic logging to a private rotating file.

This log is for debugging only; the audit trail lives in SQLite. Nothing is
written to the terminal because that would corrupt the TUI.
"""

from __future__ import annotations

import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

from pyoctopus.core.sanitize import sanitize

_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
PRIVATE_MODE = 0o600


class SafeFormatter(logging.Formatter):
    """Escape control characters so viewing the log with cat/less cannot run terminal escape sequences."""

    def format(self, record: logging.LogRecord) -> str:
        return sanitize(super().format(record), keep_newlines=True)


class PrivateRotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler whose files are always mode 0600, whatever the process umask.

    The standard handler opens each new file with open(), so files created at
    rotation get umask-derived permissions (commonly 0644).
    """

    def _open(self):
        fd = os.open(self.baseFilename, os.O_CREAT | os.O_APPEND | os.O_WRONLY, PRIVATE_MODE)
        try:
            os.fchmod(fd, PRIVATE_MODE)
            return os.fdopen(fd, self.mode, encoding=self.encoding, errors=self.errors)
        except BaseException:
            os.close(fd)
            raise


def _restrict_existing(log_path: Path, backup_count: int) -> None:
    """Tighten files left by older versions that did not enforce 0600."""
    for path in [log_path, *(Path(f"{log_path}.{i}") for i in range(1, backup_count + 1))]:
        if path.is_file() and not path.is_symlink():
            os.chmod(path, PRIVATE_MODE)


def setup_logging(log_path: Path, debug: bool = False, *, max_bytes: int = 1_000_000,
                  backup_count: int = 3) -> logging.Handler:
    log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _restrict_existing(log_path, backup_count)
    handler = PrivateRotatingFileHandler(log_path, maxBytes=max_bytes, backupCount=backup_count,
                                         encoding="utf-8")
    handler.setFormatter(SafeFormatter(_FORMAT))
    root = logging.getLogger("pyoctopus")
    for old in root.handlers:
        old.close()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if debug else logging.INFO)
    root.propagate = False
    return handler
