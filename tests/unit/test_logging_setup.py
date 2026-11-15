import logging
import os
import stat

import pytest

from pyoctopus.core.logging_setup import setup_logging


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def permissive_umask():
    old = os.umask(0o022)
    yield
    os.umask(old)


def test_new_log_file_and_directory_are_private(tmp_path, permissive_umask):
    log_path = tmp_path / "state" / "pyoctopus.log"
    setup_logging(log_path)
    logging.getLogger("pyoctopus.test").info("hello")
    assert mode(log_path) == 0o600
    assert mode(log_path.parent) == 0o700


def test_rotated_files_stay_private(tmp_path, permissive_umask):
    """Regression: files created at rotation used to be 0644 under a 022 umask."""
    log_path = tmp_path / "pyoctopus.log"
    setup_logging(log_path, max_bytes=200, backup_count=3)
    log = logging.getLogger("pyoctopus.test")
    for _ in range(40):
        log.info("x" * 60)
    files = sorted(tmp_path.glob("pyoctopus.log*"))
    assert len(files) == 4, "rotation should have produced the active file plus 3 backups"
    assert {f.name: mode(f) for f in files} == {f.name: 0o600 for f in files}


def test_existing_world_readable_logs_are_tightened(tmp_path, permissive_umask):
    log_path = tmp_path / "pyoctopus.log"
    backup = tmp_path / "pyoctopus.log.1"
    for path in (log_path, backup):
        path.write_text("old\n")
        path.chmod(0o644)
    setup_logging(log_path)
    assert mode(log_path) == 0o600
    assert mode(backup) == 0o600


def test_logging_still_writes_messages(tmp_path):
    log_path = tmp_path / "pyoctopus.log"
    setup_logging(log_path, debug=True)
    logging.getLogger("pyoctopus.test").debug("debug line é")
    assert "debug line é" in log_path.read_text(encoding="utf-8")
