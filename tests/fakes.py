"""A controllable stand-in for the psutil module. Nothing here touches real processes."""

from __future__ import annotations

import socket
from types import SimpleNamespace as NS

import psutil as real

GiB = 1024 ** 3


class FakeProcess:
    def __init__(self, ps: FakePsutil, pid: int, *, name: str = "proc", username: str | None = "tester",
                 uid: int = 1000, create_time: float = 1000.0, cpu: float = 1.0, mem: float = 0.5,
                 rss: int = 4096, status: str = "sleeping", ppid: int = 500, on_terminate: str = "exit",
                 info_error: Exception | None = None, denied: tuple[str, ...] = (), status_denied: bool = False,
                 parents: tuple[int, ...] = ()) -> None:
        self._ps = ps
        self.pid = pid
        self._name, self._username, self._uid = name, username, uid
        self._create_time, self._cpu, self._mem, self._rss = create_time, cpu, mem, rss
        self._status, self._ppid = status, ppid
        self.on_terminate = on_terminate
        self.info_error = info_error
        self.denied = denied
        self.status_denied = status_denied
        self._parents = parents
        self.gone = False
        self.terminate_calls = 0

    def _alive(self):
        if self.gone:
            raise real.NoSuchProcess(self.pid)

    @property
    def info(self) -> dict:
        if self.info_error is not None:
            raise self.info_error
        values = {"pid": self.pid, "name": self._name, "username": self._username, "cpu_percent": self._cpu,
                  "memory_percent": self._mem, "memory_info": NS(rss=self._rss), "status": self._status,
                  "create_time": self._create_time}
        return {k: (None if k in self.denied else v) for k, v in values.items()}

    def name(self):
        self._alive()
        return self._name

    def username(self):
        self._alive()
        if "username" in self.denied:
            raise real.AccessDenied(self.pid)
        return self._username

    def uids(self):
        self._alive()
        return NS(real=self._uid, effective=self._uid, saved=self._uid)

    def create_time(self):
        self._alive()
        return self._create_time

    def ppid(self):
        self._alive()
        return self._ppid

    def status(self):
        self._alive()
        if self.status_denied:
            raise real.AccessDenied(self.pid)
        return self._status

    def parents(self):
        return [self._ps.procs[p] for p in self._parents if p in self._ps.procs]

    def terminate(self):
        self.terminate_calls += 1
        behaviour = self.on_terminate
        if behaviour == "exit":
            self.gone = True
        elif behaviour == "zombie":
            self._status = real.STATUS_ZOMBIE
        elif behaviour == "denied":
            raise real.AccessDenied(self.pid)
        elif behaviour == "vanish":
            self.gone = True
            raise real.NoSuchProcess(self.pid)
        # "ignore": keeps running


class FakePsutil:
    Error = real.Error
    AccessDenied = real.AccessDenied
    NoSuchProcess = real.NoSuchProcess
    ZombieProcess = real.ZombieProcess
    AF_LINK = real.AF_LINK
    STATUS_ZOMBIE = real.STATUS_ZOMBIE
    CONN_LISTEN = real.CONN_LISTEN
    CONN_NONE = real.CONN_NONE

    def __init__(self) -> None:
        self.fail: dict[str, Exception] = {}
        self.calls: dict[str, int] = {}
        self.cpu_total = 25.0
        self.cpu_cores = [20.0, 30.0]
        self.load = (0.50, 0.40, 0.30)
        self.vm = NS(total=8 * GiB, used=2 * GiB, available=6 * GiB, percent=25.0)
        self.swap = NS(total=2 * GiB, used=GiB // 2, percent=25.0)
        self.partitions = [NS(device="/dev/sda2", mountpoint="/", fstype="ext4")]
        self.usage = {"/": NS(total=100 * GiB, used=40 * GiB, free=60 * GiB, percent=40.0)}
        self.usage_errors: dict[str, Exception] = {}
        self.if_addrs = {
            "eth0": [NS(family=socket.AF_INET, address="192.0.2.10"),
                     NS(family=socket.AF_INET6, address="2001:db8::10"),
                     NS(family=real.AF_LINK, address="52:54:00:12:34:56")],
            "lo": [NS(family=socket.AF_INET, address="127.0.0.1")],
        }
        self.if_stats = {"eth0": NS(isup=True, speed=1000, mtu=1500), "lo": NS(isup=True, speed=0, mtu=65536)}
        self.io = {"eth0": NS(bytes_recv=10_000, bytes_sent=5_000), "lo": NS(bytes_recv=100, bytes_sent=100)}
        self.conns = [
            NS(family=socket.AF_INET, type=socket.SOCK_STREAM, laddr=("0.0.0.0", 22), raddr=(),
               status=real.CONN_LISTEN, pid=None),
            NS(family=socket.AF_INET6, type=socket.SOCK_STREAM, laddr=("::1", 5432), raddr=("::1", 40000),
               status="ESTABLISHED", pid=4242),
            NS(family=socket.AF_INET, type=socket.SOCK_DGRAM, laddr=("127.0.0.53", 53), raddr=(),
               status=real.CONN_NONE, pid=None),
        ]
        self.procs: dict[int, FakeProcess] = {}
        self.add_process(4242, name="postgres", cpu=3.0, mem=2.0, create_time=1111.0)
        self.add_process(1, name="systemd", username="root", uid=0, ppid=0, create_time=10.0)
        self.user_list: list = []
        self.boot = 1_000_000.0

    def add_process(self, pid: int, **kwargs) -> FakeProcess:
        proc = FakeProcess(self, pid, **kwargs)
        self.procs[pid] = proc
        return proc

    def _call(self, name: str) -> None:
        self.calls[name] = self.calls.get(name, 0) + 1
        if name in self.fail:
            raise self.fail[name]

    def cpu_percent(self, interval=None, percpu=False):
        self._call("cpu_percent")
        return list(self.cpu_cores) if percpu else self.cpu_total

    def cpu_count(self, logical=True):
        return 2 if logical else 1

    def getloadavg(self):
        self._call("getloadavg")
        return self.load

    def virtual_memory(self):
        self._call("virtual_memory")
        return self.vm

    def swap_memory(self):
        self._call("swap_memory")
        return self.swap

    def disk_partitions(self, all=False):
        self._call("disk_partitions")
        return list(self.partitions)

    def disk_usage(self, path):
        self._call("disk_usage")
        if path in self.usage_errors:
            raise self.usage_errors[path]
        return self.usage[path]

    def net_if_addrs(self):
        self._call("net_if_addrs")
        return self.if_addrs

    def net_if_stats(self):
        self._call("net_if_stats")
        return self.if_stats

    def net_io_counters(self, pernic=True):
        self._call("net_io_counters")
        return self.io

    def net_connections(self, kind="inet"):
        self._call("net_connections")
        return list(self.conns)

    def process_iter(self, attrs=None, ad_value=None):
        self._call("process_iter")
        for proc in list(self.procs.values()):
            if not proc.gone:
                yield proc

    def Process(self, pid):
        proc = self.procs.get(pid)
        if proc is None or proc.gone:
            raise real.NoSuchProcess(pid)
        return proc

    def users(self):
        self._call("users")
        return list(self.user_list)

    def boot_time(self):
        self._call("boot_time")
        return self.boot
