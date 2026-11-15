"""System monitoring and process termination.

This is the only PyOctopus module that imports psutil. Every reading is
either real data or carries an explicit ``error``/``notes`` explanation;
missing values are ``None``, never a substituted zero.

``SystemMonitor`` is read-only. ``ProcessTerminator`` is the single
system-changing operation of Stage 3 and always goes through the audit trail.
"""

from __future__ import annotations

import json
import os
import platform
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from pyoctopus.core.errors import DatabaseError, ValidationError
from pyoctopus.core.preflight import read_os_release
from pyoctopus.core.results import ActionResult, Outcome
from pyoctopus.core.runner import Runner
from pyoctopus.core.validators import validate_pid
from pyoctopus.services.audit import AuditService

# Filesystems that do not represent storage an administrator manages.
PSEUDO_FILESYSTEMS = frozenset({
    "autofs", "binfmt_misc", "bpf", "cgroup", "cgroup2", "configfs", "debugfs", "devpts", "devtmpfs",
    "efivarfs", "fuse.gvfsd-fuse", "fuse.portal", "fuse.snapfuse", "fusectl", "hugetlbfs", "mqueue",
    "nsfs", "overlay", "proc", "pstore", "ramfs", "rpc_pipefs", "securityfs", "squashfs", "sysfs",
    "tmpfs", "tracefs",
})
EXCLUDED_MOUNT_PREFIXES = ("/snap/", "/var/snap/", "/var/lib/snapd/", "/proc", "/sys", "/dev")
EXCLUDED_DEVICE_PREFIXES = ("/dev/loop",)

PROCESS_ATTRS = ["pid", "name", "username", "cpu_percent", "memory_percent", "memory_info", "status",
                 "create_time"]
CONNECTION_LIMIT = 500
SESSION_CACHE_SECONDS = 10.0
# psutil computes CPU usage and rates from the difference between two samples. Samples taken
# milliseconds apart give a meaningless 0.0, so a section re-read within this interval returns
# the previous real sample instead.
MIN_SAMPLE_INTERVAL = 1.0
_IDENTITY_TOLERANCE = 0.01
UID_MIN = 1000          # Debian/Ubuntu default first UID for human accounts (/etc/login.defs)
NOBODY_UID = 65534


# --------------------------------------------------------------------------- data types

@dataclass(frozen=True)
class HostInfo:
    hostname: str
    os_name: str | None
    kernel: str | None
    boot_time: float | None
    uptime_seconds: float | None
    error: str | None = None


@dataclass(frozen=True)
class CpuStats:
    percent: float | None = None
    per_core: tuple[float, ...] = ()
    load_average: tuple[float, float, float] | None = None
    logical_cores: int | None = None
    physical_cores: int | None = None
    error: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class MemoryStats:
    total: int | None = None
    used: int | None = None
    available: int | None = None
    percent: float | None = None
    swap_total: int | None = None
    swap_used: int | None = None
    swap_percent: float | None = None
    error: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class DiskInfo:
    mountpoint: str
    device: str
    fstype: str
    total: int | None = None
    used: int | None = None
    free: int | None = None
    percent: float | None = None
    error: str | None = None


@dataclass(frozen=True)
class DiskStats:
    disks: tuple[DiskInfo, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class InterfaceInfo:
    name: str
    is_up: bool | None = None
    speed_mbps: int | None = None
    mtu: int | None = None
    mac: str | None = None
    addresses: tuple[tuple[str, str], ...] = ()     # (family label, address/prefix)
    rx_total: int | None = None
    tx_total: int | None = None
    rx_rate: float | None = None                     # bytes per second
    tx_rate: float | None = None


@dataclass(frozen=True)
class NetworkStats:
    interfaces: tuple[InterfaceInfo, ...] = ()
    error: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ConnectionInfo:
    proto: str
    local: str
    remote: str
    status: str
    pid: int | None
    process: str | None


@dataclass(frozen=True)
class ConnectionStats:
    connections: tuple[ConnectionInfo, ...] = ()
    total: int = 0
    error: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str | None
    username: str | None
    cpu_percent: float | None
    memory_percent: float | None
    rss: int | None
    status: str | None
    create_time: float | None


@dataclass(frozen=True)
class ProcessStats:
    processes: tuple[ProcessInfo, ...] = ()
    error: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class SessionInfo:
    user: str | None
    terminal: str | None
    host: str | None
    started: float | None
    session_class: str | None = None


@dataclass(frozen=True)
class SessionStats:
    sessions: tuple[SessionInfo, ...] = ()
    source: str | None = None         # "utmp" or "loginctl"
    error: str | None = None
    notes: tuple[str, ...] = ()

    @property
    def count(self) -> int | None:
        return None if self.error else len(self.sessions)


# --------------------------------------------------------------------------- pure helpers

def compute_rate(previous: int | None, current: int | None, elapsed: float | None) -> float | None:
    """Bytes per second between two counter samples; None when no valid rate exists.

    A counter that went backwards (interface reset, driver reload, wrap) gives
    None rather than a negative or invented rate.
    """
    if previous is None or current is None or not elapsed or elapsed <= 0:
        return None
    if current < previous:
        return None
    return (current - previous) / elapsed


def is_relevant_mount(device: str, mountpoint: str, fstype: str) -> bool:
    if fstype in PSEUDO_FILESYSTEMS:
        return False
    if device.startswith(EXCLUDED_DEVICE_PREFIXES):
        return False
    return not any(mountpoint == p.rstrip("/") or mountpoint.startswith(p) for p in EXCLUDED_MOUNT_PREFIXES)


def format_endpoint(addr: Any) -> str:
    if not addr:
        return ""
    ip, port = addr[0], addr[1]
    return f"[{ip}]:{port}" if ":" in str(ip) else f"{ip}:{port}"


def parse_loginctl_json(text: str) -> list[SessionInfo]:
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("expected a JSON list")
    sessions = []
    for item in data:
        if not isinstance(item, dict):
            continue
        session_class = item.get("class")
        # systemd >= 256 lists per-user service managers as sessions; they are not logins.
        if isinstance(session_class, str) and session_class.startswith(("manager", "background")):
            continue
        sessions.append(SessionInfo(
            user=_str_or_none(item.get("user")),
            terminal=_str_or_none(item.get("tty")) or _str_or_none(item.get("seat")),
            host=None,
            started=None,
            session_class=_str_or_none(session_class),
        ))
    return sessions


def parse_loginctl_text(text: str) -> list[SessionInfo]:
    """Parse ``loginctl list-sessions --no-legend``; only SESSION UID USER are stable across versions."""
    sessions = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[1].isdigit():
            sessions.append(SessionInfo(user=fields[2], terminal=None, host=None, started=None))
    return sessions


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


# --------------------------------------------------------------------------- monitor

class SystemMonitor:
    def __init__(self, runner: Runner, ps: Any = psutil, *, clock: Callable[[], float] = time.monotonic,
                 wall_clock: Callable[[], float] = time.time,
                 os_release_path: Path = Path("/etc/os-release")) -> None:
        self.runner = runner
        self.ps = ps
        self._clock = clock
        self._wall_clock = wall_clock
        self._os_release_path = os_release_path
        self._errors = (OSError, RuntimeError, ValueError, ps.Error)
        self._lock = threading.Lock()
        self._cpu_primed = False
        self._procs_primed = False
        self._net_previous: dict[str, tuple[int, int]] = {}
        self._net_previous_time: float | None = None
        self._session_cache: tuple[float, SessionStats] | None = None
        self._samples: dict[str, tuple[float, Any]] = {}
        self._samples_lock = threading.Lock()
        self._prime_cpu()

    def _sampled(self, key: str, read: Callable[[], Any]) -> Any:
        now = self._clock()
        with self._samples_lock:
            previous = self._samples.get(key)
            if previous is not None and now - previous[0] < MIN_SAMPLE_INTERVAL:
                return previous[1]
        value = read()
        with self._samples_lock:
            self._samples[key] = (now, value)
        return value

    def _prime_cpu(self) -> None:
        """psutil's first cpu_percent(interval=None) call has no baseline and returns a meaningless 0.0."""
        try:
            self.ps.cpu_percent(interval=None)
            self.ps.cpu_percent(interval=None, percpu=True)
            self._cpu_primed = True
        except self._errors:
            self._cpu_primed = False

    # ---- host

    def host(self) -> HostInfo:
        release = read_os_release(self._os_release_path)
        os_name = release.get("PRETTY_NAME") or None
        try:
            kernel = platform.release() or None
        except OSError:
            kernel = None
        try:
            boot = float(self.ps.boot_time())
            return HostInfo(socket.gethostname(), os_name, kernel, boot, max(0.0, self._wall_clock() - boot))
        except self._errors as exc:
            return HostInfo(socket.gethostname(), os_name, kernel, None, None, error=f"Uptime unavailable: {exc}")

    # ---- CPU

    def cpu(self) -> CpuStats:
        return self._sampled("cpu", self._read_cpu)

    def _read_cpu(self) -> CpuStats:
        with self._lock:
            if not self._cpu_primed:
                self._prime_cpu()
                return CpuStats(error="Measuring CPU usage (first sample); values appear on the next refresh.")
            try:
                percent = float(self.ps.cpu_percent(interval=None))
                per_core = tuple(float(v) for v in self.ps.cpu_percent(interval=None, percpu=True))
            except self._errors as exc:
                return CpuStats(error=f"CPU usage unavailable: {exc}")
        notes = []
        try:
            load = tuple(float(v) for v in self.ps.getloadavg())
        except (*self._errors, AttributeError):
            load = None
            notes.append("Load average is not supported on this system.")
        logical = self._safe(lambda: self.ps.cpu_count(logical=True))
        physical = self._safe(lambda: self.ps.cpu_count(logical=False))
        return CpuStats(percent, per_core, load, logical, physical, notes=tuple(notes))

    # ---- memory

    def memory(self) -> MemoryStats:
        try:
            vm = self.ps.virtual_memory()
        except self._errors as exc:
            return MemoryStats(error=f"Memory usage unavailable: {exc}")
        notes = []
        swap_total = swap_used = swap_percent = None
        try:
            sw = self.ps.swap_memory()
            swap_total, swap_used = int(sw.total), int(sw.used)
            if swap_total == 0:
                notes.append("No swap space is configured.")
            else:
                swap_percent = float(sw.percent)
        except self._errors as exc:
            notes.append(f"Swap usage unavailable: {exc}")
        return MemoryStats(int(vm.total), int(vm.used), int(vm.available), float(vm.percent),
                           swap_total, swap_used, swap_percent, notes=tuple(notes))

    # ---- disks

    def disks(self) -> DiskStats:
        try:
            partitions = self.ps.disk_partitions(all=False)
        except self._errors as exc:
            return DiskStats(error=f"Disk list unavailable: {exc}")
        by_device: dict[str, Any] = {}
        for part in partitions:
            if not is_relevant_mount(part.device, part.mountpoint, part.fstype):
                continue
            current = by_device.get(part.device)
            # Bind mounts and btrfs subvolumes repeat a device; keep its shortest mountpoint.
            if current is None or len(part.mountpoint) < len(current.mountpoint):
                by_device[part.device] = part
        disks = [self._disk_usage(p.mountpoint, p.device, p.fstype) for p in by_device.values()]
        return DiskStats(tuple(sorted(disks, key=lambda d: d.mountpoint)))

    def root_disk(self) -> DiskInfo:
        return self._disk_usage("/", "", "")

    def _disk_usage(self, mountpoint: str, device: str, fstype: str) -> DiskInfo:
        try:
            usage = self.ps.disk_usage(mountpoint)
        except self._errors as exc:
            return DiskInfo(mountpoint, device, fstype, error=f"Usage unavailable: {exc}")
        return DiskInfo(mountpoint, device, fstype, int(usage.total), int(usage.used), int(usage.free),
                        float(usage.percent))

    # ---- network

    def network(self) -> NetworkStats:
        return self._sampled("network", self._read_network)

    def _read_network(self) -> NetworkStats:
        notes: list[str] = []
        addrs = self._optional(self.ps.net_if_addrs, "Interface addresses", notes)
        stats = self._optional(self.ps.net_if_stats, "Interface state", notes)
        counters = self._optional(lambda: self.ps.net_io_counters(pernic=True), "Traffic counters", notes)
        names = sorted(set(addrs) | set(stats) | set(counters), key=lambda n: (n == "lo", n))
        if not names and notes:
            return NetworkStats(error="Network information unavailable.", notes=tuple(notes))

        with self._lock:
            now = self._clock()
            elapsed = None if self._net_previous_time is None else now - self._net_previous_time
            previous = self._net_previous
            current: dict[str, tuple[int, int]] = {}
            interfaces = []
            reset = []
            for name in names:
                io = counters.get(name)
                rx = tx = rx_rate = tx_rate = None
                if io is not None:
                    rx, tx = int(io.bytes_recv), int(io.bytes_sent)
                    current[name] = (rx, tx)
                    prev = previous.get(name)
                    if prev is not None:
                        rx_rate = compute_rate(prev[0], rx, elapsed)
                        tx_rate = compute_rate(prev[1], tx, elapsed)
                        if rx < prev[0] or tx < prev[1]:
                            reset.append(name)
                st = stats.get(name)
                mac, addresses = None, []
                for addr in addrs.get(name, ()):
                    if addr.family == self.ps.AF_LINK:
                        mac = addr.address
                    elif addr.family in (socket.AF_INET, socket.AF_INET6):
                        label = "IPv4" if addr.family == socket.AF_INET else "IPv6"
                        addresses.append((label, addr.address))
                interfaces.append(InterfaceInfo(
                    name=name,
                    is_up=None if st is None else bool(st.isup),
                    speed_mbps=None if st is None or not st.speed else int(st.speed),
                    mtu=None if st is None else int(st.mtu),
                    mac=mac,
                    addresses=tuple(addresses),
                    rx_total=rx, tx_total=tx, rx_rate=rx_rate, tx_rate=tx_rate,
                ))
            self._net_previous = current
            self._net_previous_time = now
        if elapsed is None:
            notes.append("Transfer rates appear from the next refresh.")
        if reset:
            notes.append(f"Traffic counters reset on {', '.join(reset)}; rate resumes next refresh.")
        return NetworkStats(tuple(interfaces), notes=tuple(notes))

    # ---- connections

    def connections(self, limit: int = CONNECTION_LIMIT) -> ConnectionStats:
        try:
            raw = list(self.ps.net_connections(kind="inet"))
        except self.ps.AccessDenied:
            return ConnectionStats(error="Listing connections requires root on this system.")
        except self._errors as exc:
            return ConnectionStats(error=f"Connections unavailable: {exc}")
        names: dict[int, str | None] = {}
        hidden_pid = 0
        result = []
        for conn in raw:
            proto = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
            if conn.family == socket.AF_INET6:
                proto += "6"
            if conn.pid is None:
                hidden_pid += 1
            elif conn.pid not in names:
                names[conn.pid] = self._process_name(conn.pid)
            status = conn.status if conn.status and conn.status != self.ps.CONN_NONE else "-"
            result.append(ConnectionInfo(proto, format_endpoint(conn.laddr), format_endpoint(conn.raddr),
                                         status, conn.pid, names.get(conn.pid) if conn.pid else None))
        result.sort(key=lambda c: (c.status != self.ps.CONN_LISTEN, c.proto, c.local))
        notes = []
        if hidden_pid and not self.runner.is_root:
            notes.append(f"Owning process hidden for {hidden_pid} connection(s): other users' sockets need root.")
        if len(result) > limit:
            notes.append(f"Showing the first {limit} of {len(result)} connections.")
        return ConnectionStats(tuple(result[:limit]), total=len(result), notes=tuple(notes))

    def _process_name(self, pid: int) -> str | None:
        try:
            return self.ps.Process(pid).name()
        except (self.ps.NoSuchProcess, self.ps.AccessDenied, self.ps.ZombieProcess):
            return None

    # ---- processes

    def processes(self) -> ProcessStats:
        return self._sampled("processes", self._read_processes)

    def _read_processes(self) -> ProcessStats:
        first_sample = not self._procs_primed
        result: list[ProcessInfo] = []
        denied = vanished = 0
        try:
            iterator = self.ps.process_iter(PROCESS_ATTRS, ad_value=None)
            for proc in iterator:
                try:
                    info = proc.info
                except (self.ps.NoSuchProcess, self.ps.ZombieProcess):
                    vanished += 1
                    continue
                except self.ps.AccessDenied:
                    denied += 1
                    continue
                if any(info.get(k) is None for k in ("username", "memory_info", "create_time")):
                    denied += 1
                mem = info.get("memory_info")
                cpu = info.get("cpu_percent")
                result.append(ProcessInfo(
                    pid=int(info["pid"]),
                    name=info.get("name"),
                    username=info.get("username"),
                    cpu_percent=None if first_sample or cpu is None else float(cpu),
                    memory_percent=None if info.get("memory_percent") is None else float(info["memory_percent"]),
                    rss=None if mem is None else int(mem.rss),
                    status=info.get("status"),
                    create_time=info.get("create_time"),
                ))
        except self._errors as exc:
            return ProcessStats(error=f"Process list unavailable: {exc}")
        self._procs_primed = True
        notes = []
        if first_sample:
            notes.append("Per-process CPU usage is measured from the next refresh.")
        if denied:
            notes.append(f"Some details are hidden for {denied} process(es) (permission denied).")
        if vanished:
            notes.append(f"{vanished} process(es) exited while the list was being read.")
        return ProcessStats(tuple(result), notes=tuple(notes))

    # ---- sessions

    def sessions(self) -> SessionStats:
        now = self._clock()
        if self._session_cache and now - self._session_cache[0] < SESSION_CACHE_SECONDS:
            return self._session_cache[1]
        stats = self._read_sessions()
        self._session_cache = (now, stats)
        return stats

    def _read_sessions(self) -> SessionStats:
        notes: list[str] = []
        try:
            users = list(self.ps.users())
        except self._errors as exc:
            users = []
            notes.append(f"utmp session records unavailable: {exc}")
        if users:
            return SessionStats(tuple(SessionInfo(u.name, u.terminal, u.host or None, u.started) for u in users),
                                source="utmp")
        if not notes:
            notes.append("No utmp session records; using systemd-logind (loginctl).")
        result = self.runner.run(["loginctl", "list-sessions", "--json=short", "--no-pager"], timeout=5)
        if result.ok:
            try:
                return SessionStats(tuple(parse_loginctl_json(result.stdout)), source="loginctl",
                                    notes=tuple(notes))
            except ValueError:
                pass
        if result.outcome is Outcome.ERROR and result.returncode is None:
            return SessionStats(error=f"Session information unavailable: {result.stderr}", notes=tuple(notes))
        text = self.runner.run(["loginctl", "list-sessions", "--no-legend", "--no-pager"], timeout=5)
        if text.ok:
            return SessionStats(tuple(parse_loginctl_text(text.stdout)), source="loginctl", notes=tuple(notes))
        reason = (text.stderr or result.stderr).strip() or f"loginctl exited with {text.returncode}"
        return SessionStats(error=f"Session information unavailable: {reason}", notes=tuple(notes))

    def _optional(self, fn: Callable[[], dict], label: str, notes: list[str]) -> dict:
        try:
            return fn() or {}
        except self._errors as exc:
            notes.append(f"{label} unavailable: {exc}")
            return {}

    def _safe(self, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except self._errors:
            return None


# --------------------------------------------------------------------------- termination

@dataclass(frozen=True)
class TerminationPlan:
    pid: int
    name: str
    username: str | None
    create_time: float
    method: str                              # "psutil" (own process) or "sudo" (fixed kill template)
    command: tuple[str, ...] | None
    warnings: tuple[str, ...] = ()

    @property
    def target(self) -> str:
        return f"{self.pid} ({self.name})"


@dataclass
class _Progress:
    attempted: bool = False
    signal_sent: bool | None = False         # None = unknown (command timed out)
    final_state: str | None = None
    summary: str = "Nothing was executed."
    extra: dict[str, Any] = field(default_factory=dict)


class ProcessTerminator:
    """Sends SIGTERM to one selected process, then verifies that exactly that process exited."""

    def __init__(self, runner: Runner, audit: AuditService, ps: Any = psutil, *, own_pid: int | None = None,
                 own_uid: int | None = None, wait_seconds: float = 3.0, poll_seconds: float = 0.1,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> None:
        self.runner = runner
        self.audit = audit
        self.ps = ps
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self.own_uid = os.geteuid() if own_uid is None else own_uid
        self.wait_seconds = wait_seconds
        self.poll_seconds = poll_seconds
        self._sleep = sleep
        self._clock = clock

    @staticmethod
    def kill_command(pid: int) -> tuple[str, ...]:
        return ("kill", "-s", "TERM", str(validate_pid(pid)))

    def prepare(self, pid: int | str, expected_create_time: float | None) -> TerminationPlan:
        pid = validate_pid(pid)
        if pid == 1:
            raise ValidationError("Refusing to terminate PID 1 (the init system).")
        if pid == self.own_pid:
            raise ValidationError("Refusing to terminate PyOctopus itself; press q to quit instead.")
        if expected_create_time is None:
            raise ValidationError("The process start time is unknown, so its identity cannot be checked.")
        try:
            proc = self.ps.Process(pid)
            create_time = float(proc.create_time())
            ppid = proc.ppid()
            name = proc.name()
            uid = proc.uids().real
        except self.ps.NoSuchProcess:
            raise ValidationError(f"Process {pid} no longer exists.") from None
        except self.ps.AccessDenied:
            raise ValidationError(f"Process {pid} cannot be inspected (permission denied).") from None
        if abs(create_time - float(expected_create_time)) > _IDENTITY_TOLERANCE:
            raise ValidationError(f"PID {pid} now belongs to a different process; refresh the list and try again.")
        if pid == 2 or ppid == 2:
            raise ValidationError(f"Process {pid} is a kernel thread and cannot be terminated.")
        try:
            username = proc.username()
        except (self.ps.AccessDenied, KeyError):
            username = None

        warnings = []
        if uid < UID_MIN or uid == NOBODY_UID:
            warnings.append(f"This process belongs to the system account '{username or uid}'. Terminating "
                            "system services (for example sshd, systemd-journald or dbus) can disrupt the "
                            "system or remote access.")
        if pid in self._own_ancestors():
            warnings.append("This process is a parent of PyOctopus (for example your shell or terminal); "
                            "terminating it will probably close this session.")
        if self.own_uid == 0 or uid == self.own_uid:
            return TerminationPlan(pid, name, username, create_time, "psutil", None, tuple(warnings))
        return TerminationPlan(pid, name, username, create_time, "sudo", self.kill_command(pid), tuple(warnings))

    def _own_ancestors(self) -> set[int]:
        try:
            return {p.pid for p in self.ps.Process(self.own_pid).parents()}
        except (self.ps.NoSuchProcess, self.ps.AccessDenied, OSError):
            return set()

    def record_cancelled(self, plan: TerminationPlan) -> int:
        return self.audit.record_cancelled(module="monitoring", action="process.terminate", target=plan.target,
                                           command=list(plan.command) if plan.command else None,
                                           privileged=plan.method == "sudo")

    def terminate(self, plan: TerminationPlan) -> ActionResult:
        progress = _Progress()
        details = {"pid": plan.pid, "name": plan.name, "create_time": plan.create_time, "signal": "SIGTERM",
                   "method": plan.method}
        try:
            with self.audit.record(module="monitoring", action="process.terminate", target=plan.target,
                                   command=list(plan.command) if plan.command else None,
                                   privileged=plan.method == "sudo", details=details) as entry:
                result = self._run(plan, entry, progress)
                if result.audit_id is None:
                    result = ActionResult(result.ok, result.message, result.outcome, result.details, entry.id)
                return result
        except DatabaseError as exc:
            if not progress.attempted:
                message = f"Not executed: the audit trail could not be written ({exc})."
            else:
                message = (f"{progress.summary} However, the audit record could not be completed ({exc}); "
                           "the audit entry may still show 'pending'.")
            return ActionResult(False, message, Outcome.ERROR,
                                {"signal_sent": progress.signal_sent, "final_state": progress.final_state})

    def _same_process(self, plan: TerminationPlan) -> Any | None:
        try:
            proc = self.ps.Process(plan.pid)
            if abs(float(proc.create_time()) - plan.create_time) <= _IDENTITY_TOLERANCE:
                return proc
        except (self.ps.NoSuchProcess, self.ps.ZombieProcess):
            pass
        return None

    def _run(self, plan: TerminationPlan, entry: Any, progress: _Progress) -> ActionResult:
        proc = self._same_process(plan)
        if proc is None:
            progress.summary = f"No signal was sent: process {plan.pid} had already exited or its PID was reused."
            entry.finish_outcome(Outcome.FAILURE, progress.summary)
            return ActionResult(False, progress.summary, Outcome.FAILURE)

        progress.attempted = True
        command_timed_out = False
        if plan.method == "psutil":
            try:
                proc.terminate()
            except self.ps.NoSuchProcess:
                progress.summary = f"No signal was sent: process {plan.pid} exited just before it."
                entry.finish_outcome(Outcome.FAILURE, progress.summary)
                return ActionResult(False, progress.summary, Outcome.FAILURE)
            except self.ps.AccessDenied:
                progress.summary = f"Permission denied sending SIGTERM to process {plan.pid}."
                entry.finish_outcome(Outcome.DENIED, progress.summary)
                return ActionResult(False, progress.summary, Outcome.DENIED)
            progress.signal_sent = True
        else:
            result = self.runner.run(list(plan.command), privileged=True, timeout=10)
            if result.outcome is Outcome.TIMEOUT:
                command_timed_out = True
                progress.signal_sent = None
            elif not result.ok:
                reason = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
                progress.summary = f"SIGTERM was not delivered to process {plan.pid}: {reason}"
                entry.finish(result, message=progress.summary)
                return ActionResult(False, progress.summary, result.outcome)
            else:
                progress.signal_sent = True

        state = self._wait_for_exit(plan)
        progress.final_state = state
        if command_timed_out:
            progress.summary = (f"The kill command timed out, so delivery is unconfirmed; afterwards process "
                                f"{plan.pid} {_describe_state(state)}.")
            entry.finish_outcome(Outcome.TIMEOUT, progress.summary, details={"final_state": state})
            return ActionResult(False, progress.summary, Outcome.TIMEOUT, {"final_state": state})
        if state == "exited":
            progress.summary = f"Process {plan.pid} ({plan.name}) exited after SIGTERM."
            entry.finish_outcome(Outcome.SUCCESS, progress.summary, details={"final_state": state})
            return ActionResult(True, progress.summary, Outcome.SUCCESS, {"final_state": state})
        if state == "running":
            progress.summary = (f"SIGTERM was sent, but process {plan.pid} is still running after "
                                f"{self.wait_seconds:g} s. It may be shutting down slowly or ignoring SIGTERM.")
            entry.finish_outcome(Outcome.FAILURE, progress.summary, details={"final_state": state})
            return ActionResult(False, progress.summary, Outcome.FAILURE, {"final_state": state})
        progress.summary = f"SIGTERM was sent, but whether process {plan.pid} exited could not be verified."
        entry.finish_outcome(Outcome.ERROR, progress.summary, details={"final_state": state})
        return ActionResult(False, progress.summary, Outcome.ERROR, {"final_state": state})

    def _wait_for_exit(self, plan: TerminationPlan) -> str:
        """Return 'exited', 'running' or 'unknown' for the exact process identified by pid + start time."""
        deadline = self._clock() + self.wait_seconds
        while True:
            try:
                proc = self.ps.Process(plan.pid)
                if abs(float(proc.create_time()) - plan.create_time) > _IDENTITY_TOLERANCE:
                    return "exited"                      # PID now belongs to another process
                if proc.status() == self.ps.STATUS_ZOMBIE:
                    return "exited"                      # terminated, waiting for its parent to reap it
            except (self.ps.NoSuchProcess, self.ps.ZombieProcess):
                return "exited"
            except self.ps.AccessDenied:
                return "unknown"
            if self._clock() >= deadline:
                return "running"
            self._sleep(self.poll_seconds)


def _describe_state(state: str) -> str:
    return {"exited": "has exited", "running": "is still running"}.get(state, "is in an unverifiable state")
