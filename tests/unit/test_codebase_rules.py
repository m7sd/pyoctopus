"""Static checks that enforce the security design across the whole source tree."""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "pyoctopus"
RUNNER = SRC / "core" / "runner.py"


def python_files():
    return sorted(SRC.rglob("*.py"))


def test_only_the_runner_imports_subprocess():
    offenders = []
    for path in python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            if any(name.split(".")[0] in {"subprocess", "pty"} for name in names) and path != RUNNER:
                offenders.append(str(path.relative_to(SRC)))
    assert offenders == []


def test_no_shell_true_or_os_system():
    offenders = []
    for path in python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                if not (isinstance(node.value, ast.Constant) and node.value.value is False):
                    offenders.append(f"{path.name}: shell={ast.unparse(node.value)}")
            if isinstance(node, ast.Attribute) and node.attr in {"system", "popen"} and \
                    isinstance(node.value, ast.Name) and node.value.id == "os":
                offenders.append(f"{path.name}: os.{node.attr}")
    assert offenders == []


MONITORING = SRC / "services" / "monitoring.py"
PROCESS_STARTING_CALLS = {
    "os": {"system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp", "execv", "execve", "execvp",
           "execvpe", "execl", "execle", "execlp", "execlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
           "spawnl", "spawnle", "spawnlp", "spawnlpe", "kill", "killpg"},
    "asyncio": {"create_subprocess_exec", "create_subprocess_shell"},
}


def imported_modules(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module.split(".")[0]


def test_only_the_monitoring_service_imports_psutil():
    offenders = [str(p.relative_to(SRC)) for p in python_files()
                 if p != MONITORING and "psutil" in set(imported_modules(p))]
    assert offenders == []


def test_no_process_starting_or_signalling_calls_outside_the_runner():
    """All external commands go through CommandRunner; signals only via psutil or the runner's kill template."""
    offenders = []
    for path in python_files():
        if path == RUNNER:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.attr in PROCESS_STARTING_CALLS.get(node.value.id, ()):
                    offenders.append(f"{path.name}: {node.value.id}.{node.attr}")
            if isinstance(node, ast.ImportFrom) and node.module in PROCESS_STARTING_CALLS:
                for alias in node.names:
                    if alias.name in PROCESS_STARTING_CALLS[node.module]:
                        offenders.append(f"{path.name}: from {node.module} import {alias.name}")
    assert offenders == []


def test_runner_allowlist_is_exactly_the_reviewed_set():
    from pyoctopus.core.runner import DEFAULT_ALLOWED_COMMANDS
    assert DEFAULT_ALLOWED_COMMANDS == {"true", "systemctl", "loginctl", "ufw", "kill",
                                        "useradd", "usermod", "userdel", "gpasswd", "passwd", "chage",
                                        "python3", "sshd", "journalctl", "groupadd", "groupdel"}


def test_every_account_command_has_an_argument_rule():
    from pyoctopus.core.command_rules import ARGUMENT_RULES
    from pyoctopus.core.runner import DEFAULT_ALLOWED_COMMANDS
    account_commands = {"useradd", "usermod", "userdel", "gpasswd", "passwd", "chage", "python3", "sshd",
                        "journalctl", "groupadd", "groupdel"}
    assert account_commands <= set(ARGUMENT_RULES)
    assert set(ARGUMENT_RULES) <= DEFAULT_ALLOWED_COMMANDS


def test_no_general_file_commands_are_allowlisted():
    from pyoctopus.core.runner import DEFAULT_ALLOWED_COMMANDS
    assert DEFAULT_ALLOWED_COMMANDS.isdisjoint({"cat", "tee", "mv", "cp", "chmod", "chown", "rm", "mkdir", "install",
                                                "dd", "sh", "bash", "python", "perl", "sudo", "su", "visudo"})


def test_python3_is_allowed_only_for_the_fixed_key_helper_as_a_target_user():
    """Stage 4.6: python3 is on the allowlist, but only to run core/ssh_key_helper.py's exact source,
    and only through 'sudo -n -u <non-root user>' (never as root)."""
    import pytest

    from pyoctopus.core.command_rules import AS_USER_ONLY, HELPER_SOURCE
    from pyoctopus.core.errors import CommandNotAllowed
    from pyoctopus.core.runner import CommandRunner
    assert AS_USER_ONLY == {"python3"}
    runner = CommandRunner(euid=1000)
    with pytest.raises(CommandNotAllowed):
        runner.build_argv(["python3", "-c", "print(1)"], False, as_user="bob")
    with pytest.raises(CommandNotAllowed):
        runner.build_argv(["python3", "-I", "-S", "-c", HELPER_SOURCE, "list"], True)        # as root
    assert runner.build_argv(["python3", "-I", "-S", "-c", HELPER_SOURCE, "list"], False, as_user="bob")[:4] == \
        ["sudo", "-n", "-u", "bob"]
    helper = (SRC / "core" / "ssh_key_helper.py").read_text(encoding="utf-8")
    assert "import pyoctopus" not in helper and "from pyoctopus" not in helper    # standalone (runs with -I -S)
    assert "subprocess" not in helper and "os.system" not in helper


def test_account_commands_cannot_execute_during_non_vm_tests():
    """tests/conftest.py blocks them at the subprocess boundary, even through a real CommandRunner."""
    import pytest

    from pyoctopus.core.runner import CommandRunner
    runner = CommandRunner(which=lambda name, path=None: f"/usr/sbin/{name}")
    for argv in (["userdel", "--", "pyotest-x"], ["usermod", "--lock", "--", "pyotest-x"]):
        with pytest.raises(AssertionError, match="account command"):
            runner.run(argv, privileged=True)


def test_services_do_not_import_textual():
    for path in (SRC / "services").rglob("*.py"):
        assert "textual" not in path.read_text(encoding="utf-8"), path.name


def test_sources_contain_no_raw_control_or_bidi_characters():
    """Escape sequences in source must be written as \\x1b / \\u202e, never as raw characters (Trojan Source)."""
    import re
    unsafe = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
    root = SRC.parents[1]
    offenders = [str(p.relative_to(root)) for folder in ("src", "tests", "docs")
                 for p in (root / folder).rglob("*") if p.suffix in {".py", ".md", ".sql", ".tcss"}
                 and unsafe.search(p.read_text(encoding="utf-8"))]
    assert offenders == []
