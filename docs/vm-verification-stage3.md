# Stage 3 VM verification: Dashboard and System Monitoring

Run these steps only on the **isolated Ubuntu Server 24.04 LTS VM**, never on the development host. Record each result (pass/fail plus the actual numbers) for the FYP evaluation chapter.

Some readings can only be compared with tolerances: memory and disk usage change between two commands run seconds apart.

## Safety rules

1. **Snapshot first.** Take a VM snapshot before starting, and revert to it if anything unexpected changes.
2. **Use the VM console for risky steps.** Keep the hypervisor's console window open. Every step that could cut SSH access is marked **[console]**; do it from the console, not over SSH.
3. **Terminate only processes the test starts.** Every termination step uses a harmless `sleep` or Python process started for that step, and records its PID with `track` (step 0). Every `kill` names one recorded PID; never use `pkill`, `killall` or a name pattern. Never confirm termination of any other process.
4. **Keep the audit trail.** Use a separate database for verification (`--db ~/pyoctopus-verify.db`); never delete `~/.local/share/pyoctopus/pyoctopus.db`.
5. **Change nothing else.** No step edits system binaries or files outside your home directory, apart from the UFW state described below and one transient (in-memory, file-less) failed unit in step 3.6.

## 0. Preparation

```bash
# as the normal admin user (member of sudo and adm), not root
sudo apt update && sudo apt install -y python3-venv ufw openssh-server sysstat stress-ng
# copy the project to the VM, for example: scp -r pyoctopus <vm>:~/
cd ~/pyoctopus
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
hostname                                          # note it for PYOCTOPUS_VM_HOSTNAMES
.venv/bin/pyoctopus --preflight --db ~/pyoctopus-verify.db   # record every WARN line
```

Define the PID-tracking helpers. Run this block in **every** shell you use to start or clean up test processes; it only defines functions and does not touch any process:

```bash
PIDS=~/pyoctopus-verify.pids
# start time in clock ticks since boot (field 22 of /proc/<pid>/stat); parsed after the last ")" so odd process names cannot shift it
starttime() { awk '{ sub(/.*\) /, ""); print $20 }' "/proc/$1/stat"; }
# record "PID start-time"; the start time stops a later clean-up from hitting an unrelated process that reused the PID
track() { echo "$1 $(starttime "$1")" >> "$PIDS" && echo "tracked PID $1"; }
```

**[console]** Set a known firewall state without locking yourself out:

```bash
sudo ss -tlnp | grep sshd           # note sshd's port (22 unless changed)
sudo ufw allow OpenSSH              # port 22; if sshd uses another port: sudo ufw allow <port>/tcp
sudo ufw show added                 # confirm the SSH rule is listed BEFORE enabling
sudo ufw enable                     # answer y to the "may disrupt existing ssh connections" prompt
sudo ufw status                     # expect "Status: active" and the SSH rule
```

From the host, open a **new** SSH session to confirm SSH still works before continuing.

## 1. Automated VM tests

```bash
sudo -v                                           # needed by test_privileged_noop_with_cached_sudo
PYOCTOPUS_VM_TESTS=1 PYOCTOPUS_VM_HOSTNAMES=$(hostname) .venv/bin/python -m pytest -m vm -v
```

Expect 8 tests to pass. They read system state and terminate only a `sleep 300` that the test itself starts.

| Test | What it checks |
|---|---|
| `test_systemctl_reachable` | The runner can run `systemctl` |
| `test_privileged_noop_with_cached_sudo` | `sudo -n true` works through the runner |
| `test_memory_matches_free` | RAM total equals `free -b`; available memory is within 5% |
| `test_root_disk_matches_df` | Size equals `df -B1 /`; used and free are within 50 MiB |
| `test_sessions_detect_current_login` | Your login appears in the session list |
| `test_ufw_configured_state_is_read_without_sudo` | `ENABLED=` is read from `/etc/ufw/ufw.conf` |
| `test_terminate_self_started_sleep` | The test's own `sleep` is terminated through psutil, and the audit outcome is `success` |
| `test_service_overview_matches_systemctl` | The Dashboard's running-services list equals `systemctl list-units --state=running` and includes `ssh.service` (run it from an SSH session) |

Also run the normal suite on the VM: `.venv/bin/python -m pytest`. All non-VM tests should pass there too.

## 2. Manual comparison against standard commands

Start PyOctopus in a second SSH session: `.venv/bin/pyoctopus --db ~/pyoctopus-verify.db`. For each row, compare what PyOctopus shows with the command's output, and note the difference.

| PyOctopus location | Compare with | Expected |
|---|---|---|
| Dashboard › CPU, Monitoring › CPU | `top -bn1 \| head -5`, `uptime`, `nproc` | Same core count; load averages match `uptime` |
| Dashboard › Memory, Monitoring › Memory | `free -h` | Same total; used within a few % |
| Dashboard › Root filesystem, Monitoring › Disks | `df -hT -x tmpfs -x devtmpfs -x squashfs -x overlay` | Same mounts and sizes; no snap/tmpfs rows in PyOctopus |
| Dashboard › Running services | `systemctl list-units --type=service --state=running --no-legend \| wc -l` and `systemctl --failed --type=service` | Same running count (it may lag up to 10 s); every failed unit is listed |
| Dashboard › Active users | `who`, `loginctl list-sessions` | The same users |
| Dashboard › System health | The rows above and the Firewall tile | "Healthy" only when CPU, memory and `/` are below 60 %, no service has failed and UFW is enabled. "Warning" at 60 %, a failed service or UFW off; "Critical" when memory or `/` is at 95 % or more; each reason is listed. An unreadable CPU, memory or `/` gives "Unknown", never "Healthy" |
| Monitoring › Network | `ip -br addr`, `cat /sys/class/net/<if>/statistics/rx_bytes` | Same interfaces and IPv4 addresses; totals agree |
| Monitoring › Network rates | `curl -o /dev/null http://<host-machine>/bigfile` | RX/s rises during the download |
| Monitoring › Connections | `ss -tunap` (without sudo) | Same listening ports; process names shown only for your own processes |
| Monitoring › Processes | `ps -eo pid,user,%cpu,%mem,comm --sort=-%cpu \| head` | Same top processes (CPU % differs slightly because the sampling windows differ) |
| Dashboard › Sessions, Monitoring › Sessions | `who`, `loginctl list-sessions` | Same users; on 24.04 the source should be `utmp` |
| Dashboard › Firewall (UFW) | `grep ENABLED /etc/ufw/ufw.conf`, `sudo ufw status` | "Configured" matches `ENABLED`; "Live" matches `ufw status` once authenticated |

## 3. Unavailable-data and display-safety behaviour

1. **Live firewall before sudo.** Run `sudo -k`, then start PyOctopus. The Firewall tile must show "Live: unavailable — Live status needs sudo authentication (press 'a')", while Configured still shows a value.
2. **Live firewall after sudo.** Press `a` and enter the password at the sudo prompt. Within 2 s the Live state must show `active`, and the banner must show "user + sudo authenticated".
3. **Configured differs from live [console].** Run `sudo ufw disable` (disabling never blocks SSH), wait 30 s for the live-status cache to expire, and confirm Configured=disabled and Live=inactive. Restore with `sudo ufw enable`; the SSH rule from step 0 is still present.
4. **No swap.** On a VM without swap, Memory shows "No swap space is configured.", not "0%".
5. **Hostile process names.** The kernel takes a process's name from the file it runs, so start a harmless Python sleep through a symlink whose name contains an escape sequence. Python is used because the Rust coreutils on newer Ubuntu releases refuse to run `sleep` under another name.

   ```bash
   EVIL="$HOME/$(printf 'evil\033]0;PWNED\007')"
   ln -s "$(command -v python3)" "$EVIL"
   "$EVIL" -c 'import time; time.sleep(1000)' & EVIL_PID=$!; track "$EVIL_PID"
   ```

   Start the process on its own line (not after `&&`), so `$!` is the Python process itself rather than a wrapper subshell. Then find it in Monitoring › Processes:
   - Its name must appear with visible escapes (`evil\x1b]0;PWNED\x07`).
   - The terminal's window title must **not** change.
   - Clean up with `kill "$EVIL_PID"; rm -- "$EVIL"`, then `ps -p "$EVIL_PID"` must list no process.
6. **A failed service.** Create a transient service that runs `/bin/false`, so it fails at once. `systemd-run` keeps it in memory only; it writes no unit file and starts nothing else:

   ```bash
   sudo systemd-run --unit=pyoctopus-verify-fail /bin/false
   systemctl --failed --type=service          # must list pyoctopus-verify-fail.service
   ```

   Within 10 s the Running services tile must list `pyoctopus-verify-fail.service` under "failed", and System health must show "Warning — 1 failed service(s): pyoctopus-verify-fail.service". Remove it with `sudo systemctl reset-failed pyoctopus-verify-fail.service`; within 10 s the tile shows "0 failed" again (if no other unit failed).
7. **The loginctl fallback** (when utmp is empty, or loginctl is missing) is covered by the unit tests. Do **not** move or delete `/usr/bin/loginctl` to test it.
8. **Terminal, branding and keyboard.** Do this twice: once over SSH with the window resized to 80×24 (`stty size` prints `24 80`), and once on the VM console **[console]**.
   - PyOctopus opens straight onto the Dashboard, with no splash screen. At 80×24 the title line reads "PyOctopus  Linux Administration & Security Console"; in a window of 30 rows or more the block-letter wordmark appears instead. The header shows "PyOctopus — Linux Administration & Security Console" in every module.
   - Block and line characters display as shapes, not as `?` or boxes. If they don't, record the terminal and its `locale` output.
   - Without touching the mouse: open every module with `↑`/`↓` and `Enter`, return with `Esc`, switch Monitoring sections with `[`/`]`, filter with `/`, and press `?` for help. The footer shows `q Quit` without being cut off.

## 4. Process termination (self-started harmless processes only)

1. **Your own process.** Run `sleep 1000 & PID=$!; track "$PID"` and note the PID it prints.
   1. In Monitoring › Processes, type `sleep` in the filter, select that PID, press `t`, then confirm.
   2. Expect "Process <PID> (sleep) exited after SIGTERM."
   3. Check with `ps -p <PID>`: no such process.
   4. On the Dashboard, the recent audit entry is `process.terminate` with outcome `success`.
2. **Cancelling.** Repeat with a new `sleep 1000 & PID=$!; track "$PID"`, but press `n`. Expect audit outcome `cancelled`, and the process still running (`ps -p "$PID"`). Clean up with `kill "$PID"`, then `ps -p "$PID"` must list no process.
3. **A process that ignores SIGTERM.** Start a Python process that sets SIGTERM to "ignore" and then sleeps. Unlike a shell `trap`, this sets the kernel's ignore flag on the very process PyOctopus will signal, with no wrapper process in between:

   ```bash
   python3 -c 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(1000)' & PID=$!; track "$PID"
   sleep 1                                                       # let Python install the handler
   (( 0x$(awk '/^SigIgn/ {print $2}' "/proc/$PID/status") & 0x4000 )) && echo "SIGTERM is ignored"
   kill -TERM "$PID"; sleep 1; ps -o pid=,args= -p "$PID"        # must still be listed
   ```

   Do not continue unless it prints `SIGTERM is ignored` and `ps` still lists the process (bit `0x4000` of `SigIgn` is signal 15, SIGTERM). Then type `python3` in the filter, select **that PID**, and terminate it as above. After about 3 s expect "SIGTERM was sent, but process … is still running", and audit outcome `failure`. Clean up with `kill -9 "$PID"`, then `ps -p "$PID"` must list no process.
4. **Another user's process.** Start a `sleep` as `nobody` that reports its own PID: `sh` prints `$$` and then `exec` replaces itself with `sleep`, so the recorded PID is the `sleep`, not `sudo` or the shell:

   ```bash
   sudo -v                                                       # authenticate first so the background sudo does not wait for a password
   sudo -u nobody sh -c 'echo "$$"; exec sleep 1000' > ~/pyoctopus-verify-nobody.pid &
   sleep 1; NOBODY_PID=$(cat ~/pyoctopus-verify-nobody.pid); track "$NOBODY_PID"
   ps -o pid=,user=,args= -p "$NOBODY_PID"                       # expect: <PID> nobody sleep 1000
   ```

   Select that PID. The dialog must show the system-account warning and `Command: sudo -n -- kill -s TERM <PID>`.
   1. With sudo **not** authenticated (`sudo -k`): confirm. Expect "SIGTERM was not delivered … authentication is required", audit outcome `denied`, and the process still running.
   2. Press `a` to authenticate, then repeat. Expect `success`, `is_privileged = 1` in the audit, and the process gone.
5. **Refusals [console].** Run PyOctopus from the VM console for this step.
   - Select PID 1 and press `t`: expect "Refusing to terminate PID 1" and no dialog.
   - PyOctopus's own PID is refused the same way.
   - Select the console login shell (the parent of PyOctopus): the dialog must warn that terminating it will close the session. **Press `n`.**
   - Do not test this over SSH, where the parent is your SSH session.

## 5. Threshold alerts

Keep the **Dashboard visible** throughout. Alerts are evaluated only while the Dashboard or System Monitoring is on screen (see the limitations in `docs/design-decisions.md`).

1. **CPU (safe):** run `stress-ng --cpu $(nproc) --timeout 40s`.
   - The CPU tile first shows "Status: Elevated" and a line counting up, such as "90%+ for 6 s (critical at 15 s)".
   - After about 15 s of sustained load, expect exactly one red "CRITICAL: CPU usage" pop-up, "Status: CRITICAL" in the tile, "Critical — CPU critical at …" in System health and a `cpu_critical` row in Recent alerts; nothing more while the load continues.
   - After the load stops, expect one "CPU recovered" pop-up and one `cpu_recovered` event.
   - **Warning level:** `stress-ng --cpu $(nproc) --cpu-load 80 --timeout 45s` keeps CPU near 80 %: after about 30 s expect one "CPU warning" pop-up and a `cpu_warning` event.
2. **Memory (optional) [console, snapshot].** The memory alert level is 60 %, so the test only needs to bring the VM's memory use above that. Start from the console on a fresh snapshot anyway: if other programs already use a lot of RAM, the extra load can still trigger the kernel's OOM killer, which may kill sshd or PyOctopus:

   ```bash
   stress-ng --vm 1 --vm-bytes 70% --timeout 30s
   ```

   Expect one `memory_threshold` warning and one `memory_recovered` event.
3. **Check the stored events:**

```bash
python3 -c "import sqlite3,os;c=sqlite3.connect(os.path.expanduser('~/pyoctopus-verify.db'));print(c.execute('select occurred_at,event_type,message from system_events order by id').fetchall())"
```

Do not test disk alerts by filling the root filesystem: a full root disk can stop logging and SSH logins.

## 6. Resource usage baseline (input for the evaluation chapter)

With PyOctopus running on the Dashboard, measure for 60 s in another session:

```bash
pidstat -u -r -p $(pgrep -f 'bin/pyoctopus') 5 12
```

`pidstat` comes from the `sysstat` package installed in step 0. Record the mean CPU% and RSS, then repeat with System Monitoring › Processes visible. A rough check on the development host gave about 1% CPU and 55 MiB RSS; that is **not** a VM result.

## 7. Clean-up

```bash
# stop only the tracked test processes that are still running; an entry is skipped
# unless both its PID and its start time still match, so a reused PID is never hit
while read -r pid start; do
  [ "$(starttime "$pid" 2>/dev/null)" = "$start" ] || continue
  ps -o pid=,user=,args= -p "$pid"   # shows what is being stopped
  if [ -O "/proc/$pid" ]; then kill -9 "$pid"; else sudo kill -9 "$pid"; fi   # sudo only for step 4.4's nobody process
done < "$PIDS"
rm -f -- "$PIDS" ~/pyoctopus-verify-nobody.pid
sudo systemctl reset-failed pyoctopus-verify-fail.service 2>/dev/null   # only if step 3.6 left it
sudo ufw status                      # leave the firewall in the state your evaluation plan expects
mv ~/pyoctopus-verify.db ~/pyoctopus-verify-$(date +%Y%m%d-%H%M).db   # keep it as evidence; never delete it
```

Revert to the snapshot if anything outside these steps changed.
