from pyoctopus.core.preflight import (
    check_firewall_conflict,
    check_os,
    check_privileges,
    check_python,
    check_tools,
    read_os_release,
)
from pyoctopus.core.privilege import PrivilegeStatus


def status(**overrides):
    values = dict(user="alice", hostname="vm", is_root=False, groups=frozenset({"sudo", "adm"}), sudo_cached=True)
    values.update(overrides)
    return PrivilegeStatus(**values)


def test_read_os_release(tmp_path):
    path = tmp_path / "os-release"
    path.write_text('PRETTY_NAME="Ubuntu 24.04.1 LTS"\nID=ubuntu\nID_LIKE=debian\n# comment\n')
    assert read_os_release(path) == {"PRETTY_NAME": "Ubuntu 24.04.1 LTS", "ID": "ubuntu", "ID_LIKE": "debian"}
    assert read_os_release(tmp_path / "missing") == {}


def test_os_support():
    assert check_os({"ID": "ubuntu"}).status == "ok"
    assert check_os({"ID": "debian"}).status == "ok"
    assert check_os({"ID": "linuxmint", "ID_LIKE": "ubuntu debian"}).status == "ok"
    assert check_os({"ID": "fedora"}).status == "warning"


def test_python_version():
    assert check_python((3, 11, 0)).status == "ok"
    assert check_python((3, 10, 12)).status == "error"


def test_missing_tool_is_warning():
    checks = check_tools(lambda name, path=None: None if name == "ufw" else f"/usr/sbin/{name}")
    by_name = {c.name: c for c in checks}
    assert by_name["tool:ufw"].status == "warning"
    assert "Firewall" in by_name["tool:ufw"].message
    assert by_name["tool:systemctl"].status == "ok"


def test_privilege_checks():
    assert [c.status for c in check_privileges(status())] == ["ok", "ok"]
    assert check_privileges(status(sudo_cached=False))[0].status == "warning"
    assert "not in the sudo group" in check_privileges(status(groups=frozenset(), sudo_cached=False))[0].message
    assert "root" in check_privileges(status(is_root=True))[0].message
    assert check_privileges(status(groups=frozenset({"sudo"})))[1].status == "warning"
    assert check_privileges(status(groups=frozenset({"sudo", "systemd-journal"})))[1].status == "ok"


def test_sudoers_rule_access_without_sudo_group_is_ok():
    """Regression: sudo granted by a sudoers rule (no 'sudo' group) was reported as 'will fail'."""
    [privilege, _] = check_privileges(status(groups=frozenset({"wheel", "adm"}), sudo_cached=True))
    assert privilege.status == "ok"
    assert "will fail" not in privilege.message


def test_unknown_sudo_access_is_a_warning_not_a_definitive_failure():
    [privilege, _] = check_privileges(status(groups=frozenset({"adm"}), sudo_cached=False))
    assert privilege.status == "warning"
    assert "Could not confirm sudo access" in privilege.message
    assert "will fail" not in privilege.message


def test_in_sudo_group_but_not_authenticated():
    [privilege, _] = check_privileges(status(sudo_cached=False))
    assert privilege.status == "warning"
    assert "Press 'a'" in privilege.message


def test_privilege_check_never_runs_commands(fake_runner):
    check_privileges(status(groups=frozenset(), sudo_cached=False))
    assert fake_runner.calls == []


def test_firewalld_conflict(fake_runner):
    which = lambda name, path=None: f"/usr/bin/{name}"
    fake_runner.script(["systemctl", "is-active", "--", "firewalld.service"], stdout="active\n")
    assert check_firewall_conflict(fake_runner, which).status == "warning"
    fake_runner.script(["systemctl", "is-active", "--", "firewalld.service"], stdout="inactive\n", returncode=3)
    assert check_firewall_conflict(fake_runner, which).status == "ok"
    assert check_firewall_conflict(fake_runner, lambda name, path=None: None).status == "ok"
    assert all(not privileged for _, privileged in fake_runner.calls)
