import json

from pyoctopus.cli import build_context, main, print_preflight
from pyoctopus.core.results import Outcome
from pyoctopus.db.migrate import current_version, discover_migrations


def which_all(name, path=None):
    return f"/usr/bin/{name}"


def test_build_context_migrates_and_audits_sudo_check(settings, fake_runner):
    fake_runner.script(["true"], returncode=1, stderr="sudo: interactive authentication is required",
                       outcome=Outcome.DENIED)
    ctx = build_context(settings, runner=fake_runner, which=which_all)
    try:
        assert current_version(ctx.db) == len(discover_migrations()) == 3
        assert ctx.privileges.sudo_cached is False
        [entry] = ctx.audit.recent()
        assert entry["action"] == "session.sudo_check"
        assert entry["outcome"] == "denied"
        assert json.loads(entry["command"]) == ["sudo", "-n", "--", "true"]
        assert entry["is_privileged"] == 1
        warnings = ctx.system_events.recent(event_type="preflight")
        assert any("sudo is not authenticated" in w["message"] for w in warnings)
    finally:
        ctx.db.close()


def test_build_context_as_root_skips_sudo(settings, fake_runner):
    fake_runner.root = True
    ctx = build_context(settings, runner=fake_runner, which=which_all)
    try:
        assert ctx.privileges.sudo_cached is True
        assert ctx.audit.recent() == []
        assert ["true"] not in [list(argv) for argv, _ in fake_runner.calls]
    finally:
        ctx.db.close()


def test_print_preflight_exit_code(settings, fake_runner, capsys):
    ctx = build_context(settings, runner=fake_runner, which=which_all)
    try:
        assert print_preflight(ctx) == 0
        assert "[OK  ] python" in capsys.readouterr().out
    finally:
        ctx.db.close()


def test_main_preflight_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    db_path = tmp_path / "e2e.db"
    code = main(["--preflight", "--db", str(db_path)])
    assert code in (0, 1)
    assert db_path.exists()
    assert (tmp_path / "state" / "pyoctopus" / "pyoctopus.log").exists()
    assert "python" in capsys.readouterr().out
