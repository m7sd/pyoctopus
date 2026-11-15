"""Regression tests: an unhandled exception inside the TUI must be logged and give a non-zero exit."""

import logging

import pytest

import pyoctopus.cli as cli
from pyoctopus.app import PyOctopusApp
from tests.conftest import FakeRunner


async def test_unhandled_handler_exception_sets_return_code_and_logs(app_context, caplog):
    """Proves Textual swallows the exception itself (exits with code 1) and our hook logs it."""
    def explode():
        raise RuntimeError("injected handler failure")

    app = PyOctopusApp(app_context)
    with caplog.at_level(logging.CRITICAL, logger="pyoctopus"):
        with pytest.raises(RuntimeError, match="injected handler failure"):
            async with app.run_test() as pilot:
                app.call_later(explode)   # runs inside Textual's message loop, like a real handler
                await pilot.pause()
    assert app.return_code == 1
    [record] = [r for r in caplog.records if r.levelno == logging.CRITICAL]
    assert record.exc_info[1].args == ("injected handler failure",)


async def test_normal_quit_keeps_return_code_zero(app_context, caplog):
    app = PyOctopusApp(app_context)
    async with app.run_test() as pilot:
        await pilot.press("q")
    assert app.return_code == 0
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.fixture
def headless_main(monkeypatch, tmp_path):
    """Run the real cli.main() with a FakeRunner and a headless Textual app."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    real_build = cli.build_context
    monkeypatch.setattr(cli, "build_context", lambda settings: real_build(settings, runner=FakeRunner()))
    real_run = PyOctopusApp.run
    monkeypatch.setattr(PyOctopusApp, "run", lambda self: real_run(self, headless=True))
    db_path = tmp_path / "main.db"
    log_path = tmp_path / "state" / "pyoctopus" / "pyoctopus.log"

    def run():
        return cli.main(["--db", str(db_path)])
    return run, db_path, log_path


def system_events(db_path):
    import sqlite3
    from contextlib import closing
    with closing(sqlite3.connect(db_path)) as conn:
        return [row[0] for row in conn.execute("SELECT event_type FROM system_events ORDER BY id")]


def test_main_returns_nonzero_and_logs_traceback_after_crash(headless_main, monkeypatch, capsys):
    run, db_path, log_path = headless_main

    def crash_on_mount(self):
        raise RuntimeError("injected crash during mount")
    monkeypatch.setattr(PyOctopusApp, "on_mount", crash_on_mount)

    assert run() == 1
    log_text = log_path.read_text(encoding="utf-8")
    assert "Unhandled exception; PyOctopus is exiting" in log_text
    assert "Traceback" in log_text and "injected crash during mount" in log_text
    assert "exited with return code 1" in log_text
    assert "app_crash" in system_events(db_path)
    assert "app_stop" not in system_events(db_path)
    assert "unexpected error" in capsys.readouterr().err


def test_main_returns_zero_on_clean_exit(headless_main, monkeypatch):
    run, db_path, log_path = headless_main
    monkeypatch.setattr(PyOctopusApp, "on_mount", lambda self: self.exit())
    assert run() == 0
    assert system_events(db_path)[-2:] == ["app_start", "app_stop"]
    assert "Unhandled exception" not in log_path.read_text(encoding="utf-8")


def test_main_handles_exception_raised_outside_event_loop(headless_main, monkeypatch):
    run, db_path, log_path = headless_main

    def broken_run(self):
        raise OSError("terminal unavailable")
    monkeypatch.setattr(PyOctopusApp, "run", broken_run)
    assert run() == 1
    assert "terminal unavailable" in log_path.read_text(encoding="utf-8")
    assert "app_crash" in system_events(db_path)
