import socket
from types import SimpleNamespace as NS

import psutil as real
import pytest

from pyoctopus.core.results import Outcome
from pyoctopus.services.monitoring import (
    SystemMonitor,
    compute_rate,
    format_endpoint,
    is_relevant_mount,
    parse_loginctl_json,
    parse_loginctl_text,
)
from tests.fakes import GiB, FakePsutil


class Clock:
    def __init__(self, now=100.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def monitor(fake_runner, fake_ps, clock):
    return SystemMonitor(fake_runner, ps=fake_ps, clock=clock, wall_clock=lambda: 1_003_600.0)


# ---- CPU

def test_cpu_normal_reading(monitor):
    cpu = monitor.cpu()
    assert cpu.error is None
    assert cpu.percent == 25.0
    assert cpu.per_core == (20.0, 30.0)
    assert cpu.load_average == (0.5, 0.4, 0.3)
    assert (cpu.logical_cores, cpu.physical_cores) == (2, 1)


def test_cpu_is_primed_at_construction(fake_runner, fake_ps):
    SystemMonitor(fake_runner, ps=fake_ps)
    assert fake_ps.calls["cpu_percent"] == 2


def test_cpu_first_sample_is_not_reported_as_zero_when_priming_failed(fake_runner, fake_ps, clock):
    fake_ps.fail["cpu_percent"] = OSError("not ready")
    monitor = SystemMonitor(fake_runner, ps=fake_ps, clock=clock)
    del fake_ps.fail["cpu_percent"]
    first = monitor.cpu()
    assert first.percent is None and "first sample" in first.error
    clock.now += 2.0                                   # next refresh
    assert monitor.cpu().percent == 25.0


def test_cpu_error_is_unavailable_not_zero(monitor, fake_ps):
    fake_ps.fail["cpu_percent"] = OSError("/proc/stat unreadable")
    cpu = monitor.cpu()
    assert cpu.percent is None
    assert "unavailable" in cpu.error and "/proc/stat" in cpu.error


def test_load_average_unsupported(monitor, fake_ps):
    fake_ps.fail["getloadavg"] = OSError("not supported")
    cpu = monitor.cpu()
    assert cpu.load_average is None
    assert any("Load average" in n for n in cpu.notes)
    assert cpu.percent == 25.0


# ---- memory

def test_memory_normal(monitor):
    mem = monitor.memory()
    assert (mem.total, mem.used, mem.available, mem.percent) == (8 * GiB, 2 * GiB, 6 * GiB, 25.0)
    assert mem.swap_percent == 25.0 and mem.notes == ()


def test_no_swap_configured_is_noted_not_a_percentage(monitor, fake_ps):
    fake_ps.swap = NS(total=0, used=0, percent=0.0)
    mem = monitor.memory()
    assert mem.swap_total == 0 and mem.swap_percent is None
    assert "No swap" in mem.notes[0]


def test_swap_error_keeps_ram_reading(monitor, fake_ps):
    fake_ps.fail["swap_memory"] = OSError("denied")
    mem = monitor.memory()
    assert mem.percent == 25.0 and mem.swap_total is None
    assert "Swap usage unavailable" in mem.notes[0]


def test_memory_error(monitor, fake_ps):
    fake_ps.fail["virtual_memory"] = RuntimeError("boom")
    mem = monitor.memory()
    assert mem.percent is None and "Memory usage unavailable" in mem.error


# ---- disks

@pytest.mark.parametrize("device, mount, fstype, expected", [
    ("/dev/sda2", "/", "ext4", True),
    ("/dev/sda1", "/boot/efi", "vfat", True),
    ("/dev/sdb1", "/media/usb", "exfat", True),
    ("tmpfs", "/run", "tmpfs", False),
    ("/dev/loop3", "/snap/core22/2411", "squashfs", False),
    ("/dev/loop9", "/mnt/image", "ext4", False),
    ("overlay", "/var/lib/docker/overlay2/x/merged", "overlay", False),
    ("proc", "/proc", "proc", False),
    ("/dev/sda2", "/var/snap/lxd/common/ns", "ext4", False),
    ("devtmpfs", "/dev", "devtmpfs", False),
])
def test_mount_relevance(device, mount, fstype, expected):
    assert is_relevant_mount(device, mount, fstype) is expected


def test_disks_filter_pseudo_and_snap_mounts_and_dedupe_bind_mounts(monitor, fake_ps):
    fake_ps.partitions = [
        NS(device="/dev/sda2", mountpoint="/", fstype="ext4"),
        NS(device="/dev/sda2", mountpoint="/var/lib/bind-copy", fstype="ext4"),
        NS(device="/dev/sda1", mountpoint="/boot/efi", fstype="vfat"),
        NS(device="/dev/loop0", mountpoint="/snap/bare/5", fstype="squashfs"),
        NS(device="tmpfs", mountpoint="/run/user/1000", fstype="tmpfs"),
    ]
    fake_ps.usage["/boot/efi"] = NS(total=GiB, used=GiB // 10, free=GiB - GiB // 10, percent=10.0)
    disks = monitor.disks()
    assert [d.mountpoint for d in disks.disks] == ["/", "/boot/efi"]
    assert disks.disks[0].percent == 40.0


def test_disk_usage_permission_error_is_per_disk(monitor, fake_ps):
    fake_ps.partitions.append(NS(device="/dev/sdb1", mountpoint="/srv/private", fstype="ext4"))
    fake_ps.usage_errors["/srv/private"] = PermissionError("denied")
    disks = monitor.disks()
    private = [d for d in disks.disks if d.mountpoint == "/srv/private"][0]
    assert private.percent is None and "Usage unavailable" in private.error
    assert [d for d in disks.disks if d.mountpoint == "/"][0].percent == 40.0


def test_disk_list_error(monitor, fake_ps):
    fake_ps.fail["disk_partitions"] = OSError("mtab missing")
    assert "Disk list unavailable" in monitor.disks().error


def test_root_disk(monitor, fake_ps):
    assert monitor.root_disk().percent == 40.0
    fake_ps.usage_errors["/"] = OSError("I/O error")
    assert monitor.root_disk().error.startswith("Usage unavailable")


# ---- network

@pytest.mark.parametrize("previous, current, elapsed, expected", [
    (1000, 3000, 2.0, 1000.0),
    (1000, 1000, 2.0, 0.0),
    (5000, 100, 2.0, None),       # counter reset
    (None, 100, 2.0, None),       # first sample
    (100, None, 2.0, None),
    (100, 200, 0.0, None),
    (100, 200, None, None),
    (100, 200, -1.0, None),
])
def test_compute_rate(previous, current, elapsed, expected):
    assert compute_rate(previous, current, elapsed) == expected


def test_network_first_sample_has_no_rates(monitor):
    net = monitor.network()
    eth0 = net.interfaces[0]
    assert eth0.name == "eth0" and net.interfaces[-1].name == "lo"
    assert eth0.rx_rate is None and eth0.tx_rate is None
    assert eth0.rx_total == 10_000
    assert any("next refresh" in n for n in net.notes)


def test_network_rates_from_consecutive_samples(monitor, fake_ps, clock):
    monitor.network()
    clock.now += 2.0
    fake_ps.io["eth0"] = NS(bytes_recv=14_000, bytes_sent=6_000)
    eth0 = monitor.network().interfaces[0]
    assert eth0.rx_rate == 2000.0 and eth0.tx_rate == 500.0


def test_network_counter_reset_gives_no_rate_and_a_note(monitor, fake_ps, clock):
    monitor.network()
    clock.now += 2.0
    fake_ps.io["eth0"] = NS(bytes_recv=50, bytes_sent=6_000)
    net = monitor.network()
    eth0 = net.interfaces[0]
    assert eth0.rx_rate is None and eth0.tx_rate == 500.0
    assert any("reset on eth0" in n for n in net.notes)


def test_network_interface_details(monitor):
    eth0 = monitor.network().interfaces[0]
    assert eth0.is_up is True and eth0.speed_mbps == 1000 and eth0.mtu == 1500
    assert eth0.mac == "52:54:00:12:34:56"
    assert eth0.addresses == (("IPv4", "192.0.2.10"), ("IPv6", "2001:db8::10"))


def test_network_missing_stats_for_interface(monitor, fake_ps):
    fake_ps.if_addrs["wg0"] = [NS(family=socket.AF_INET, address="10.8.0.1")]
    wg0 = [i for i in monitor.network().interfaces if i.name == "wg0"][0]
    assert wg0.is_up is None and wg0.rx_total is None and wg0.rx_rate is None


def test_network_partial_failure_is_noted(monitor, fake_ps):
    fake_ps.fail["net_io_counters"] = OSError("denied")
    net = monitor.network()
    assert net.error is None
    assert net.interfaces[0].rx_total is None
    assert any("Traffic counters unavailable" in n for n in net.notes)


def test_network_total_failure(monitor, fake_ps):
    for name in ("net_if_addrs", "net_if_stats", "net_io_counters"):
        fake_ps.fail[name] = OSError("no /sys/class/net")
    assert monitor.network().error == "Network information unavailable."


# ---- connections

def test_format_endpoint():
    assert format_endpoint(("192.0.2.1", 22)) == "192.0.2.1:22"
    assert format_endpoint(("::1", 5432)) == "[::1]:5432"
    assert format_endpoint(()) == ""


def test_connections(monitor):
    stats = monitor.connections()
    first, *rest = stats.connections
    assert first.status == real.CONN_LISTEN and first.local == "0.0.0.0:22" and first.pid is None
    pg = [c for c in stats.connections if c.pid == 4242][0]
    assert pg.proto == "tcp6" and pg.remote == "[::1]:40000" and pg.process == "postgres"
    dns = [c for c in stats.connections if c.proto == "udp"][0]
    assert dns.status == "-"
    assert stats.total == 3
    assert any("need root" in n for n in stats.notes)


def test_connections_process_lookup_failure(monitor, fake_ps):
    del fake_ps.procs[4242]
    pg = [c for c in monitor.connections().connections if c.pid == 4242][0]
    assert pg.process is None


def test_connections_access_denied(monitor, fake_ps):
    fake_ps.fail["net_connections"] = real.AccessDenied()
    assert "requires root" in monitor.connections().error


def test_connections_limit(monitor, fake_ps):
    fake_ps.conns = fake_ps.conns * 5
    stats = monitor.connections(limit=4)
    assert len(stats.connections) == 4 and stats.total == 15
    assert any("first 4 of 15" in n for n in stats.notes)


# ---- processes

def test_processes_first_sample_hides_cpu(monitor):
    stats = monitor.processes()
    assert all(p.cpu_percent is None for p in stats.processes)
    assert any("next refresh" in n for n in stats.notes)
    postgres = [p for p in stats.processes if p.pid == 4242][0]
    assert postgres.name == "postgres" and postgres.memory_percent == 2.0 and postgres.rss == 4096
    assert postgres.create_time == 1111.0


def test_processes_second_sample_reports_cpu(monitor, clock):
    monitor.processes()
    clock.now += 2.0
    postgres = [p for p in monitor.processes().processes if p.pid == 4242][0]
    assert postgres.cpu_percent == 3.0


def test_processes_disappearing_during_collection(monitor, fake_ps):
    fake_ps.add_process(5000, info_error=real.NoSuchProcess(5000))
    fake_ps.add_process(5001, info_error=real.ZombieProcess(5001))
    stats = monitor.processes()
    assert 5000 not in {p.pid for p in stats.processes}
    assert any("2 process(es) exited" in n for n in stats.notes)


def test_processes_access_denied_fields(monitor, fake_ps):
    fake_ps.add_process(6000, name="secret", denied=("username", "memory_info"))
    fake_ps.add_process(6001, info_error=real.AccessDenied(6001))
    stats = monitor.processes()
    secret = [p for p in stats.processes if p.pid == 6000][0]
    assert secret.username is None and secret.rss is None
    assert 6001 not in {p.pid for p in stats.processes}
    assert any("hidden for 2 process(es)" in n for n in stats.notes)


def test_process_iteration_error(monitor, fake_ps):
    fake_ps.fail["process_iter"] = OSError("/proc not mounted")
    assert "Process list unavailable" in monitor.processes().error


# ---- sessions

def test_sessions_from_utmp(monitor, fake_ps, fake_runner):
    fake_ps.user_list = [NS(name="alice", terminal="pts/0", host="192.0.2.5", started=1_000_100.0)]
    stats = monitor.sessions()
    assert stats.source == "utmp" and stats.count == 1
    assert stats.sessions[0].host == "192.0.2.5"
    assert fake_runner.calls == []


LOGINCTL_JSON = ('[{"session":"2","uid":1000,"user":"msd","seat":"seat0","tty":"tty2","class":"user"},'
                 '{"session":"3","uid":1000,"user":"msd","seat":null,"tty":null,"class":"manager"},'
                 '{"session":"7","uid":1001,"user":"bob","seat":null,"tty":"pts/1","class":"user"}]')


def test_sessions_fall_back_to_loginctl_json_when_utmp_empty(monitor, fake_runner):
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"], stdout=LOGINCTL_JSON)
    stats = monitor.sessions()
    assert stats.source == "loginctl" and stats.count == 2
    assert [(s.user, s.terminal) for s in stats.sessions] == [("msd", "tty2"), ("bob", "pts/1")]
    assert any("loginctl" in n for n in stats.notes)
    assert all(not privileged for _, privileged in fake_runner.calls)


def test_sessions_text_fallback_for_older_systemd(monitor, fake_runner):
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"], returncode=1,
                       stderr="Unknown option --json", outcome=Outcome.FAILURE)
    fake_runner.script(["loginctl", "list-sessions", "--no-legend", "--no-pager"],
                       stdout="     4 1000 alice seat0 tty2\n    12 1001 bob         pts/3\n")
    stats = monitor.sessions()
    assert [s.user for s in stats.sessions] == ["alice", "bob"]


def test_sessions_unavailable_when_loginctl_missing(monitor, fake_runner):
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"], returncode=None,
                       stderr="Command not found: loginctl", outcome=Outcome.ERROR)
    stats = monitor.sessions()
    assert stats.count is None and "loginctl" in stats.error


def test_sessions_unavailable_when_both_loginctl_forms_fail(monitor, fake_runner):
    for argv in (["loginctl", "list-sessions", "--json=short", "--no-pager"],
                 ["loginctl", "list-sessions", "--no-legend", "--no-pager"]):
        fake_runner.script(argv, returncode=1, stderr="Failed to connect to bus", outcome=Outcome.FAILURE)
    stats = monitor.sessions()
    assert stats.count is None and "Failed to connect to bus" in stats.error


def test_sessions_utmp_error_still_falls_back(monitor, fake_ps, fake_runner):
    fake_ps.fail["users"] = OSError("utmp corrupt")
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"], stdout="[]")
    stats = monitor.sessions()
    assert stats.count == 0 and stats.error is None
    assert "utmp corrupt" in stats.notes[0]


def test_sessions_are_cached_briefly(monitor, fake_runner, clock):
    fake_runner.script(["loginctl", "list-sessions", "--json=short", "--no-pager"], stdout=LOGINCTL_JSON)
    monitor.sessions()
    monitor.sessions()
    assert len(fake_runner.calls) == 1
    clock.now += 11
    monitor.sessions()
    assert len(fake_runner.calls) == 2


def test_parse_loginctl_json_rejects_non_list():
    with pytest.raises(ValueError):
        parse_loginctl_json('{"not": "a list"}')


def test_parse_loginctl_text_ignores_junk():
    assert parse_loginctl_text("\nNo sessions.\n  x y\n") == []


# ---- host

def test_host_info(monitor, tmp_path, fake_runner, fake_ps):
    release = tmp_path / "os-release"
    release.write_text('PRETTY_NAME="Ubuntu 24.04.1 LTS"\n')
    monitor = SystemMonitor(fake_runner, ps=fake_ps, wall_clock=lambda: 1_003_600.0, os_release_path=release)
    host = monitor.host()
    assert host.os_name == "Ubuntu 24.04.1 LTS"
    assert host.uptime_seconds == 3600.0 and host.error is None


def test_host_uptime_unavailable(monitor, fake_ps):
    fake_ps.fail["boot_time"] = OSError("no btime")
    host = monitor.host()
    assert host.uptime_seconds is None and "Uptime unavailable" in host.error


def test_real_psutil_smoke(fake_runner):
    """Read-only call against the real psutil to prove the attribute names match the library."""
    monitor = SystemMonitor(fake_runner)
    assert monitor.memory().total > 0
    assert monitor.root_disk().total > 0
    assert monitor.processes().processes
    assert isinstance(FakePsutil.AF_LINK, type(real.AF_LINK))


# ---- minimum sampling interval (Stage 3 review: back-to-back psutil samples read 0.0)

def test_cpu_reread_within_interval_returns_previous_real_sample(monitor, fake_ps, clock):
    first = monitor.cpu()
    fake_ps.cpu_total = 0.0                      # what real psutil returns for a back-to-back call
    clock.now += 0.2
    assert monitor.cpu() is first
    clock.now += 1.0
    assert monitor.cpu().percent == 0.0          # a genuine new sample after the interval


def test_processes_reread_within_interval_is_not_resampled(monitor, fake_ps, clock):
    monitor.processes()
    clock.now += 2.0
    second = monitor.processes()
    calls = fake_ps.calls["process_iter"]
    clock.now += 0.1
    assert monitor.processes() is second
    assert fake_ps.calls["process_iter"] == calls


def test_network_reread_within_interval_keeps_rates(monitor, fake_ps, clock):
    monitor.network()
    clock.now += 2.0
    fake_ps.io["eth0"] = NS(bytes_recv=14_000, bytes_sent=6_000)
    rated = monitor.network()
    clock.now += 0.05
    again = monitor.network()
    assert again is rated and again.interfaces[0].rx_rate == 2000.0
