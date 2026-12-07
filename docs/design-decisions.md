# PyOctopus design decisions

This file records each significant decision, the alternatives considered, and where an idea came from. It is written to support the FYP report and viva.

The reference project is ServAnvil (https://github.com/amj-n/ServAnvil, MIT License, Go). Its source was studied in Stage 1. **No ServAnvil code has been copied.** Where a ServAnvil idea was adopted, it was re-implemented independently in Python, and it is marked "(idea from ServAnvil)" below.

## Approved Stage 1 decisions

| ID | Decision | Reason |
|---|---|---|
| D1 | New package `pyoctopus/`; the earlier curses prototype (`../Pyoctopus/`) is left untouched and logic is ported piece by piece | The approved stack is Textual; moving from curses to Textual changes every UI file anyway |
| D2 | UFW is the only firewall backend | UFW is the native frontend on Ubuntu/Debian, the target operating systems |
| D3 | The prototype's network module and offensive-tool installer are excluded | Not one of the seven approved modules |
| D4 | The app runs unprivileged; privileged commands use `sudo -n`, and the user authenticates with `sudo -v` while the TUI is suspended | Least privilege. A sudo password prompt inside a full-screen TUI corrupts the display |
| D5 | Repository at `FYP Pyoctopus/pyoctopus/` | Next to the prototype |
| D6 | Cancelled confirmations are audited with outcome `cancelled` | Gives evidence of what administrators declined, useful for usability evaluation |
| D7 | Python 3.11+ | Debian 12 ships 3.11; `StrEnum` needs 3.11 |

## Architecture

The code is layered as **UI → services → core/db**, and dependencies only point downward.

- The UI never runs commands or SQL directly.
- Services receive the runner and the audit service through their constructors (dependency injection), so tests can pass a `FakeRunner` and a temporary database.
- ServAnvil mixes prompting, command execution and printing inside the same functions. Separating them is what makes PyOctopus unit-testable.

## Command execution (`core/runner.py`)

`core/runner.py` is the only module that imports `subprocess`; `tests/unit/test_codebase_rules.py` enforces this. The runner has these properties:

- **Argument lists, never `shell=True`.** User input is never parsed by a shell. This test is also enforced statically.
- **An allowlist of bare executable names**, resolved against `PATH=/usr/sbin:/usr/bin:/sbin:/bin`. A planted binary earlier in the user's PATH cannot be picked up.
- **Environment reduced to `PATH`, `LC_ALL=C` and `LANG=C`.** Parsed output does not change with the user's language.
- **A timeout on every call**, with stdin closed, so a command that unexpectedly prompts fails instead of hanging the UI.
- **Privilege only through `sudo -n --`.** `-n` makes sudo fail instead of prompting, and `--` stops sudo from treating later arguments as its own options.
- **Runtime failures are returned as `CommandResult` objects, not raised.** This covers a missing binary, a non-zero exit, a timeout and a sudo refusal. The caller can then audit the real outcome.

ServAnvil, by contrast, calls `exec.Command` separately in each package, with no timeouts, and expects to be run as root. The ServAnvil idea kept here is passing arguments as a list rather than a string.

**Finding during Stage 2.** Ubuntu 25.10+ ships `sudo-rs`, whose refusal message is "interactive authentication is required". Classic sudo says "a password is required". The development host runs sudo-rs 0.2.13, so both messages are recognised and both have tests.

## Validation (`core/validators.py`)

All user input is validated before it reaches a command.

- **Usernames and groups** follow the Debian `adduser` default `NAME_REGEX`: lowercase, starting with a letter or `_`, at most 32 characters. This also blocks option injection such as `-o` and path tricks such as `../`. Two ServAnvil ideas are kept: rejecting a leading `-` or `.`, and rejecting all-digit names.
- **Ports accept ASCII digits only.** A test found that Python's `str.isdigit()` and `int()` also accept full-width digits such as `２２`.
- **IP addresses and networks** are parsed with the standard `ipaddress` module and normalised.

## Database (`db/`)

The schema has six tables: `audit_logs`, `firewall_actions`, `user_activity`, `security_events`, `system_events` and `reports`.

- **`audit_logs` is the single record of who did what and the real outcome.** The domain tables link to it through `audit_id` instead of repeating the actor, time and outcome.
- **Allowed values are enforced by the database itself.** `CHECK` constraints cover outcomes, modules, severities and the port range.
- **Re-scanning the same log does not create duplicates.** `security_events.fingerprint` is `UNIQUE`.
- **Timestamps** are UTC ISO-8601 text.
- **Migrations** are numbered `.sql` files tracked with `PRAGMA user_version`. Each migration runs in one transaction, so a failed migration leaves the database unchanged. A database newer than the code is refused.
- **Files are private.** The database file is mode 0600 and its directory 0700. WAL mode is on, so the UI thread and worker threads can read while a write is in progress.
- **Limitation: the audit trail is not tamper-proof.** The database is owned by the user, so it is at best tamper-evident. The system's own sudo log (`/var/log/auth.log` or the journal) is an independent record of every privileged command.

ServAnvil, by contrast, writes a JSON-lines file only in its users/groups package. It records successes only, and its delete-user path writes no record at all.

## Audit (`services/audit.py`)

`AuditService.record()` is a context manager:

1. It writes a `pending` row before the command runs.
2. It updates that row with the real outcome, return code and error text afterwards.
3. If the code raises an exception, the row is closed as `error`.
4. If the process is killed, the `pending` row remains as evidence that the action was attempted.

The recorded command is the effective one, including the `sudo -n --` prefix. Passwords are never passed in argv, so they never reach the audit trail.

Each start-up records one audited privileged action, `session.sudo_check`.

## UI (`app.py`, `ui/`)

- **Banner** showing host, invoking user and privilege state (idea from ServAnvil's session banner).
- **Confirmation dialog** for destructive actions. It shows the exact command and focuses Cancel by default (idea from ServAnvil's yes/no confirmations, extended to show the command).
- **Untrusted text is rendered with markup disabled.** Usernames, log lines and command output therefore cannot inject Rich/Textual markup.
- **Handlers are wrapped with `@guarded`.** Expected errors become notifications. Unexpected ones show a dialog and are written to the diagnostic log instead of crashing the terminal.

## Stage 2.1 fixes (found by the pre-Stage 3 review)

- **Output decoding.** The runner decodes output as UTF-8 with `errors="replace"`. Log lines, process names and attacker-chosen SSH usernames can contain bytes that are not valid UTF-8; these become U+FFFD instead of crashing the runner.
- **NUL bytes.** An argument containing a NUL byte is rejected with `CommandNotAllowed` before any process starts. This is the same controlled error as an allowlist violation, and it is audited as `error` when raised inside an audit block.
- **Crash exit code.** Textual catches every uncaught exception itself: in handlers, timers and workers. It renders the exception and exits with `return_code = 1`, so a `try/except` around `app.run()` never sees it.
  - `PyOctopusApp._handle_exception` logs the traceback, then defers to Textual.
  - `cli.main` checks the public `return_code` and records an `app_crash` system event.
  - The hook is private Textual API. That risk is accepted because Textual is pinned to 8.2.x and `tests/ui/test_crash_handling.py` fails if the hook stops being called.
- **Log permissions.** `PrivateRotatingFileHandler` opens every log file with mode 0600, including the new file created at each rotation. Older files with looser permissions are tightened at start-up.
- **sudo preflight.** A user can hold sudo rights through a sudoers rule without being in the `sudo` group, and `/etc/sudoers` can't be read without root. So:
  - when sudo is already authenticated, preflight reports "ok";
  - otherwise it reports access as unconfirmed (a warning) rather than claiming actions will fail.

## Stage 3: Dashboard and System Monitoring

- **psutil is confined to `services/monitoring.py`.** A rule test enforces this. Every reading is either a real value or `None` with an explanation in `error` or `notes`. Two cases are deliberately not shown as 0:
  - **First CPU sample:** psutil's first `cpu_percent(interval=None)` call returns a meaningless 0.0, so the monitor primes the counter when it is created.
  - **First per-process sample:** per-process CPU is shown as `n/a` until a second sample exists.
- **Refresh model.**
  - Each live view runs one thread worker per tick and skips a tick while the previous collection is still running, so threads never pile up.
  - Only the visible module refreshes, and in System Monitoring only the visible tab is collected.
  - Timers pause when the view is hidden. Collection errors appear in the view's status line instead of closing the app.
- **Markup safety.** Textual's `DataTable` parses plain `str` cells as markup, which was verified in the Textual 8.2.8 source. All system-provided values (process names, users, addresses, audit targets) are therefore passed as `rich.text.Text`. Tests show that text like `[/][bold red]` is displayed literally and does not crash the UI.
- **Sessions.** `psutil.users()` reads utmp. Ubuntu 26.04 (the development host) has no `/run/utmp`, so the list is empty there. The monitor falls back to `loginctl list-sessions --json=short`, and to the plain-text listing on older systemd. It ignores the `manager`/`background` session classes that systemd 256+ adds, because they are not logins.
- **Disks.** Pseudo-filesystems (tmpfs, overlay, squashfs …), Snap mounts and loop devices are hidden. Bind mounts are shown once, at their shortest mountpoint.
- **UFW status is read-only and has two parts.**
  - *Configured* comes from `ENABLED=` in the world-readable `/etc/ufw/ufw.conf`; it says whether UFW starts at boot.
  - *Live* is `ufw status`, which needs root. It is queried only when sudo credentials are already cached, at most every 30 s.
  - Live reads are deliberately **not** written to the audit trail: they change nothing, and auditing a poll would flood it. This narrows the Stage 1 plan's note about recording privileged reads. sudo itself still logs each call in the system auth log.
- **Process termination.** Inspired by ServAnvil's `confirmSelfModification`, but ServAnvil has no process management; this is an independent design.
  - Refuses PID 1, PyOctopus itself, kernel threads and a PID whose start time has changed (PID reuse).
  - Warns when the target is an ancestor of PyOctopus, such as your shell.
  - Your own processes receive SIGTERM through psutil. Other users' processes are signalled with the fixed template `kill -s TERM <validated pid>` through `sudo -n`, and the confirmation dialog shows that exact command.
  - Success is recorded only after the same PID and start time are confirmed gone (or a zombie) within 3 s. Otherwise the outcome is `failure`, `timeout` or `error`, with the observed state described.
  - If the audit update fails after the signal was sent, the user is told that the signal was sent and that the audit entry may still say `pending`.
- **Alerts.** Memory and disk alerts use hysteresis:
  - A warning is recorded once, when a value crosses its threshold.
  - Recovery is recorded once, when the value falls 5 points below the threshold.
  - Levels: 60 % for memory and every disk (`Thresholds` in `config.py`), so recovery is recorded below 55 %. The level was lowered from 90 % so that an alert can be shown safely on the evaluation VM: memory or disk never has to be pushed close to exhaustion. The Dashboard health "Warning" uses the same level; "Critical" stays at 95 %.
- **CPU alert levels (`CpuTracker` in `services/alerts.py`).** CPU has four levels instead of one threshold:

  | CPU usage | Level | Behaviour |
  |---|---|---|
  | below 70 % | Normal | nothing |
  | 70 % or more | Elevated | shown in the CPU tile and the Monitoring CPU tab only; no pop-up, not recorded |
  | 75 % or more **for 30 s** | Warning | one warning pop-up and one `cpu_warning` event (severity `warning`) |
  | 90 % or more **for 15 s** | Critical | one red pop-up (10 s) and one `cpu_critical` event (severity `error`) |

  - **Duration-based.** Each level has a timer that starts with the first reading at or above it, and restarts as soon as one reading falls below it. A 2-second spike, or CPU that swings around 75 %, never alerts. Readings more than 10 s apart (the screen was hidden) restart the timers, as nothing is known about the time in between.
  - **Going down is immediate.** Critical falls back to Warning as soon as CPU is below 90 % but still at 75 % or more ("eased" pop-up, recorded as `cpu_warning`), and Warning or Critical ends as soon as CPU is below 75 % (one "CPU recovered" pop-up, `cpu_recovered` event). Waiting for a duration on the way down as well would keep a red alert on screen after the load is gone. Going up again needs the full duration, so a value hovering around a level cannot produce a pop-up on every refresh.
  - **No duplicates.** A pop-up and a database row are produced only when the level changes; readings that keep the level produce neither, however the percentage moves. Normal ↔ Elevated changes are shown on screen only.
  - **Readings.** The CPU percentage is still `psutil.cpu_percent(interval=None)` in the refresh worker, every 2 s (`Settings.refresh_interval`). psutil measures from the previous call, so each reading is the average over the last ~2 s, the same value as `cpu_percent(interval=2)` but without blocking a thread for 2 s.
  - The levels and durations are `Thresholds.cpu_*` in `config.py`; the System health CPU check follows the same level (below).
  - Limitation: alerts are evaluated only while the Dashboard or System Monitoring is visible, and alert state resets when PyOctopus restarts.
- **Allowlist.** It grew to `true, systemctl, loginctl, ufw, kill`, and a test pins that exact set. The allowlist is still per executable, so the safety of `ufw` and `kill` relies on the services using fixed argument templates.

## Stage 3 review (pre-Stage 4)

Each defect below was reproduced before it was fixed, and each has regression tests.

1. **Terminal escape injection (high).**
   - **Problem:** Rich and Textual write control characters to the terminal unchanged, and any local user chooses their own process names. A process named `evil\x1b]0;PWNED\x07` changed the administrator's terminal title on a real pseudo-terminal. A right-to-left override (U+202E) could also make a name such as `gpj\u202eexe.txt` display misleadingly.
   - **Fix:** `core/sanitize.py` replaces C0/C1 controls, DEL and bidirectional overrides with visible escapes (`\x1b`, `\u202e`). It is applied to every display path: table cells and tiles (`fmt.plain`), dialogs, notifications (`PyOctopusApp.notify`), the banner and the diagnostic log (`SafeFormatter`).
   - **Dialog spoofing:** the confirmation dialog escapes newlines in process names, so a name cannot add a fake "Command:" line.
   - **ServAnvil comparison:** ServAnvil's `sanitizeLogCell` strips control characters from log cells. PyOctopus escapes them visibly instead, so the administrator can see that a name was crafted.
2. **Fake 0.0 readings.** psutil returns 0.0 when CPU usage is sampled twice within milliseconds; this was reproduced for both system and per-process CPU. Switching tabs right after a refresh caused such reads. CPU, processes and network now keep a minimum sampling interval of 1 s and return the previous real sample inside it.
3. **Hidden views redrawn.** A refresh that finished after the view was hidden still redrew it. Such results are now discarded, but their alert notifications are still shown, and the alert was already stored.
4. **Stale CPU-alert streak.** The CPU alert's "3 consecutive samples" streak survived while the screen was hidden, so samples minutes apart could count as sustained load. The streak now restarts after a gap of more than 10 s.
5. **Hardening (not a defect).** Terminating a process owned by a system account (UID below 1000, or `nobody`) shows a warning, because stopping services such as sshd can cut remote access.

Verified without changes:
- **Shutdown during a refresh is safe.** `asyncio.run` waits for the thread executor, so a running collection finishes before `cli.main` closes the database. Quitting can therefore be delayed by up to the command timeouts (5 s for loginctl, 10 s for ufw).
- **Every runner call uses a fixed argument list.** The only value derived from user selection is the PID in `kill -s TERM <pid>`, and that PID is validated as ASCII digits and re-formatted from an integer.

### Limitations of visibility-dependent monitoring

- **Alerts depend on what is on screen.** Alerts are evaluated only while the Dashboard or System Monitoring is visible, and only for the metrics on that screen:
  - Dashboard: CPU, memory and the root disk.
  - Monitoring: the active tab only.
- **Missed and late events.** A threshold crossed while you are on another module is not recorded. Recovery is recorded only the next time the metric is sampled.
- **No persistence.** Alert state is held in memory: after a restart, a metric that is still high raises a new alert.
- **Not continuous monitoring.** PyOctopus is an interactive tool, not a monitoring daemon. Continuous monitoring would need a background service, which is outside the approved scope; it is listed as future work.

## Stage 3.3: requirements compliance corrections (pre-Stage 4)

An audit against the Stage 1–3 requirements found two Dashboard items missing: a running-services overview and an overall system-health indicator. Both were added; nothing else changed in behaviour.

- **Running services (`services/service_status.py`).**
  - One fixed, unprivileged, read-only command through the central runner: `systemctl list-units --type=service --state=running,failed --no-legend --no-pager --plain`. `systemctl` was already on the allowlist, so the allowlist is unchanged.
  - It is cached for 10 s, so the 2 s dashboard refresh does not start a process every time.
  - Older systemd prints "●" before failed units; the parser accepts both forms.
  - A missing `systemctl`, a host without systemd, a timeout and any other failure each give an explanation instead of a count. "0 running" is shown only when the command succeeded.
  - Unit names are shown through `fmt.sanitize`, like every other host-provided string.
  - This is an overview only. Starting, stopping and inspecting services belongs to the Service Management module.
- **System health (`services/health.py`).**
  - A pure function over readings the Dashboard already takes: CPU, memory, `/`, failed services and the UFW state.
  - **Warning:** memory or `/` at the threshold-alert level (60 % by default), the CPU alert at its Warning level, a failed service, or UFW inactive / disabled at boot. Memory and disk checks apply to the current sample; unlike alerts, no sustained period is required.
  - **Critical:** memory or `/` at 95 % or more (`Thresholds.memory_percent_critical` / `disk_percent_critical`), i.e. close to exhaustion, or the CPU alert at its Critical level.
  - **CPU follows the CPU alert level**, not the single reading, so the health line, the CPU tile and the pop-ups always agree: a one-off 100 % reading is still "ok", and Elevated is informational ("ok"). Earlier, CPU alone could never make health Critical; with the explicit Critical CPU level (90 %+ for 15 s) it now does.
  - **Healthy:** no warning or critical check, and CPU, memory and `/` were all read.
  - **Unknown:** CPU, memory or `/` could not be read (and nothing is wrong elsewhere). These three are essential, so their absence never produces "Healthy". Services and firewall may be legitimately unavailable (no systemd in a container, no UFW); they are listed as "not checked" without blocking "Healthy".
  - The issues are listed critical first, then warnings.
  - *Stage 3.3 verification fix:* the first version had no critical level and reported "Healthy" when CPU, memory or disk were unavailable but the other checks passed.
  - No new state is stored and nothing is audited: the line only summarises what is on screen.
- **Active users.** The Sessions tile was renamed "Active users". It already listed the logged-in users and the session count.

## Stage 4.1: User & Access foundation (no user-visible features yet)

Stage 4 builds module 3 in steps. 4.1 adds only the foundation; no account can be changed from the app yet.

- **Argument rules (`core/command_rules.py`).** The allowlist is per executable, which is not enough for account tools: `userdel -r` deletes the home directory, and `usermod -G` without `-a` replaces every supplementary group. Each account command is therefore allowed only in exact shapes, checked by `CommandRunner.build_argv` before any process starts:
  - `useradd --create-home --user-group --shell S [--comment C] -- USER`
  - `usermod` with exactly one of `--comment C`, `--shell S`, `--lock`, `--unlock`, `--lock --expiredate 1` (disable), `--unlock --expiredate ''` (enable), `--append --groups G`, then `-- USER`
  - `userdel -- USER`: never `-r`/`--remove` or `-f`/`--force`, so home directories are always kept
  - `gpasswd --delete USER GROUP`
  - read-only: `passwd --status --all` and `chage --list -- USER`
  - Names are re-validated in the rules, `root` is refused as a target, and `root`, `shadow`, `disk` and `kmem` are refused as groups, whatever the calling code decided.
  - A command that needs a rule cannot be allowlisted without one: the runner refuses to start.
  - The existing commands (`true`, `systemctl`, `loginctl`, `ufw`, `kill`) keep their behaviour.
  - No general-purpose file command (`cat`, `tee`, `mv`, `chmod` …) is allowed; a rule test pins this.
- **`AccountReader` (`services/accounts.py`).**
  - Reads `/etc/passwd`, `/etc/group`, `/etc/login.defs` and `/etc/shells` directly: world-readable, no commands, local accounts only.
  - Human accounts are `UID_MIN`–`UID_MAX` from `login.defs` (Debian defaults 1000–60000), excluding `nobody`.
  - Malformed, NIS and duplicate lines are skipped and counted. An unreadable `passwd` or `group` marks the snapshot incomplete, and every change is then refused.
  - Password state comes from `passwd --status --all` and expiry from `chage --list`, only when sudo is already authenticated. These outputs contain no password hashes; `/etc/shadow` is never read and `getent shadow` is never used.
- **`ProtectionPolicy` (`services/account_policy.py`).** Pure functions:
  - Root and system accounts are never changed.
  - The current session's account cannot be deleted, locked, disabled or lose `sudo`.
  - Deleting or disabling a logged-in user is refused; if sessions cannot be read, refused.
  - The last known viable administrator cannot be removed; if that cannot be determined, refused.
  - Blocked groups are refused, privileged groups (`adm`, `docker`, `lxd` …) get a warning, and `sudo`/`admin` change only through the sudo actions.
  - The policy is checked when a plan is built and again just before it runs.
- **Limitation: sudo-group membership is not proof of sudo privileges.** A *viable administrator* is a member of `sudo` or `admin` with a usable password (`P`) and an unexpired account. That matches the default Ubuntu/Debian sudoers rules, but PyOctopus does not read `/etc/sudoers`:
  - the `%sudo` rule may have been removed or restricted;
  - `NOPASSWD` rules make a password unnecessary;
  - `/etc/sudoers.d` can grant rights to users outside these groups.
  - The safeguard is therefore "last *known* viable administrator". The UI must never describe group membership as effective privileges.
- **Lock vs disable.** `usermod --lock` only disables the password; SSH key logins still work (the usermod manual says to also set the expiry date to 1 to lock the account). PyOctopus keeps them as two operations: *lock* (password) and *disable* (`--lock --expiredate 1`, which blocks SSH keys too).
- **Migration 0002.** Extends `user_activity.operation` with `modify`, `disable`, `enable`, `ssh_key_add` and `ssh_key_remove`. SQLite cannot alter a CHECK constraint, so the table is rebuilt (create, copy with ids, drop, rename, re-index) inside the migration's single transaction. A failure at any point, even after the old table was dropped, rolls back to the intact version-1 table; a test proves this.
- **Plan → confirm → execute (`services/user_admin.py`).**
  - `AccountPlan` holds the exact command, the warnings and whether typed confirmation is needed.
  - `AccountAdmin.execute` re-checks the policy, runs the command through the runner and records an audit entry (module `users`) linked to a `user_activity` row. `record_cancelled` audits declined plans.
  - The plan builders and UI arrive in Stage 4.3 onwards.
- **Test isolation.**
  - An automatic fixture in `tests/conftest.py` replaces `subprocess.run` during every non-VM test and fails the test if an account command reaches it, directly or behind `sudo`. That is the only call PyOctopus uses to start processes (a rule test keeps it that way).
  - It does **not** intercept other process APIs (`subprocess.Popen`, `os.exec*`, `os.posix_spawn`) called directly from test code, nor a runner created before the fixture ran. Ordinary tests use `FakeRunner`, so they never reach a real process at all; the guard is a second line of defence, not the first.
  - To make the guard possible the runner now looks up `subprocess.run` when it is constructed rather than at import; its behaviour is otherwise unchanged.

### Proposed SSH public-key design (for review before Stage 4.6; not implemented)

General file commands run through sudo are not acceptable here. Root following a symlink planted in a user's home is a classic privilege escalation, and a chain of `tee`/`mv`/`chmod` calls cannot check what it opens. Proposal:

1. **One fixed helper, run as the target user.**
   - Command: `sudo -n -u <user> -- python3 -I -S -c <HELPER_SOURCE> list|add|remove`.
   - `HELPER_SOURCE` is a constant in PyOctopus. The `python3` argument rule accepts the call only when that argument is byte-for-byte equal to it, so no other code can run.
   - The key arrives on stdin, never in argv.
   - Running as the user (not root) means the kernel limits any mistake to files that user could already change.
   - Needs one runner extension: `as_user` → `sudo -n -u <validated user> --`.
2. **Inside the helper, every path step is opened without following symlinks:**
   - `open(home, O_DIRECTORY|O_NOFOLLOW)`, then `.ssh` and `authorized_keys` relative to that descriptor, with `O_NOFOLLOW`;
   - `fstat` checks: owner is the user, not group- or world-writable, a regular file / directory;
   - *add* appends;
   - *remove* writes a temporary file (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600), `fsync`s it, `os.replace`s it relative to the directory descriptor, and `fsync`s the directory;
   - existing lines, including ones with options, are preserved byte for byte.
3. **Key validation in PyOctopus first:**
   - one line, no options, no `PRIVATE KEY`;
   - allowed types (DSA is not allowed);
   - the type inside the key data matches the declared type;
   - `ssh-keygen -l -f -` fingerprints it. That tool *accepts* option-prefixed lines, so option rejection must happen before it.
4. **Non-default key paths:**
   - `sudo -n sshd -T -C user=<user>,host=localhost,addr=127.0.0.1` (read-only; rule: exactly that shape) reports the effective `AuthorizedKeysFile`, including `Match` blocks.
   - If it is not `.ssh/authorized_keys .ssh/authorized_keys2`, PyOctopus warns that changes may have no effect.
   - If `sshd` is not installed, it says so.
5. **Audit:** fingerprint, type and sanitised comment only.

## Stage 4.2: read-only Users and Groups (module 3)

### Stage 4.1 security review

Five checks were made on the Stage 4.1 code before building the UI. Three found real defects, fixed with regression tests (none had reached the app, because nothing called `AccountAdmin` yet):

1. **The command could differ from what the policy checked (high).** `AccountPlan.argv` was a free field, independent of `action`, `username` and `group`, so a plan "unlock carol" could carry `userdel -- admin2`. Now the command is derived from the plan's fields (`AccountPlan.argv` is a property), and inconsistent plans are rejected in `__post_init__`.
2. **The fresh re-check was not guaranteed (medium).** `AccountAdmin` called whatever `recheck` function it was given. It now evaluates the policy itself (`AccountAdmin.current_decision`): fresh snapshot, admin password/expiry state when the target is an administrator, and logged-in users for delete/disable. Callers cannot replace it.
3. **Rules could be replaced (medium).** `CommandRunner(argument_rules=…)` refused a missing rule but accepted a permissive replacement. The parameter is gone; the built-in rules always apply, whatever allowlist a runner is given.
4. **Test isolation was overstated (documentation).** The guard replaces `subprocess.run` only. The wording in `tests/conftest.py` and above now says exactly what it does and does not intercept.
5. **Migration 0002** was confirmed to keep rows, ids, the foreign key (`ON DELETE CASCADE`) and indexes; the test now also runs `PRAGMA foreign_key_check`.

### The screen (`ui/screens/users.py`)

- **Users tab:** user, UID, type, password state, expiry, primary group, supplementary groups, home, shell. The security-relevant columns come first, so they are visible on an 80-column terminal. Long values are cut with "…" (`fmt.clip`); the details view shows them in full.
- **Groups tab:** group, GID, members (including users whose primary group it is), and a note: root-equivalent and blocked, sudo by default rule (unverified), privileged, the user's private group, regular or system.
- **Details (Enter):** every field, plus the account state in words (active, password locked, expired, disabled). For members of `sudo`/`admin` it says that group membership is not proof of effective sudo privileges.
- **Public data needs no sudo.** It comes from `AccountReader.snapshot()`.
- **Privileged data is never assumed.**
  - Password state and expiry are read only when sudo is already authenticated: on first display, on `r`, and when the sudo state changes (e.g. after `a`). The 60 s timer re-reads only the files, because each sudo call is written to the system auth log.
  - Without sudo the cells say "needs sudo"; a refused read says "unavailable". Neither is ever shown as "usable" or "never".
  - Expiry is read for human accounts only (one `chage` per account); system accounts show "not read".
- **Read-only:** the screen has no action that changes anything; a test presses the keys later steps will use and checks that only the two read-only commands ran.
- **Navigation fix found while testing:** with focus in a table, `]`/`[` used to bounce straight back to the same tab. Textual moved focus from the now-hidden table to a widget in the hidden pane, and `TabbedContent` re-activated that pane. This also affected System Monitoring since Stage 3.2 (its test only pressed `]` from the tab strip). Both views now move focus to the new tab's table.

## Stage 4.3: creating local users

- **Flow.** `c` on the Users tab → form (username, shell from a list, optional comment) → `AccountAdmin.plan_create` in a worker → confirmation dialog with the exact command, home directory, primary group and shell → `AccountAdmin.execute` in a worker. One account change at a time.
- **Command:** `useradd --create-home --user-group --shell S [--comment C] -- USER`, derived from the plan (`AccountPlan.argv`) and checked again by the runner's argument rule.
- **Checks, at planning and again inside `execute`:**
  - **Name.** The POSIX/Debian rule `^[a-z_][a-z0-9_-]*\$?$`, at most 32 characters. One trailing `$` is now accepted (Samba machine accounts), a deliberate change from Stage 2, which rejected it. Reserved system names (`root`, `daemon`, `nobody`, `sshd`, `www-data` …) and names starting `systemd-` or `_` are refused.
  - **No existing user or group of that name**, in `/etc/passwd`/`/etc/group` *and* any NSS source (`getpwnam`/`getgrnam`, e.g. LDAP).
  - **The home directory must not already exist.** A leftover from a deleted account would be reused by `useradd`, with the new user not owning the old files.
  - **Shell:** must be listed in `/etc/shells`. **Comment:** `validate_gecos`.
  - **sudo must already be authenticated.** Without it, `c` explains how to authenticate (`a`) instead of opening the form; if it expires before execution, nothing runs and the attempt is audited as `denied`.
- **Home base** comes from `HOME=` in `/etc/default/useradd` (default `/home`), so the confirmation shows the real path.
- **No retry; results verified.** The command runs once. Afterwards the account files are read again:
  - on success, missing pieces (user entry, primary group, shell, home) are reported as warnings;
  - on failure or timeout, anything partly created is listed ("may be partly created … nothing was retried or removed").
  - The findings are stored in the audit entry's details.
- **Audit.** Every attempt is a `user.create` entry (module `users`) linked to a `user_activity` `create` row: success, failure, timeout, denied (policy or sudo at execution) and cancelled (at the confirmation). Closing the form records nothing, because nothing was planned. Form validation errors are shown inline and not audited, like the refused PID 1 in process termination.
- **No password is set.** The confirmation says so: the account cannot log in with a password until an administrator runs `sudo passwd <user>`.
- **80×24.** The shared confirmation dialog now scrolls its message area; the command and the buttons always stay visible. Before this, a long message pushed the buttons out of view at 24 rows.
- **Naming.** The plan's field is `login_shell`, not `shell`, so the static rule that bans `shell=` keyword arguments (to catch `shell=True`) keeps working without an exception.

## Stage 4.4: account state and deletion

Two decisions were confirmed with the project owner before implementation:

1. **Deletion keeps the home by default; removal is an opt-in.** `userdel -- USER` keeps the home directory and mail spool. The dialog offers "Also remove the home and mail spool (permanent)" (`userdel --remove -- USER`). Choosing it needs a second typed confirmation: the home path. The argument rule now accepts exactly these two shapes; `-r`, `-f` and `--force` are still refused.
2. **Disable/enable use the expiry date only.** `usermod --expiredate 1` / `--expiredate ''`. Expiry blocks every login, SSH keys included. The password lock is a separate operation (`--lock` / `--unlock`), so enabling an account never silently unlocks a password that was locked on purpose. The Stage 4.1 shapes (`--lock --expiredate 1`, `--unlock --expiredate ''`) are retired.

- **Plans read the current state first** (`AccountAdmin.account_state`: `passwd --status`, `chage --list`). A change that would do nothing is refused before confirmation: locking a locked password, unlocking one that is not locked, disabling an expired account, enabling an account without an expiry date. The `l` chooser shows these options disabled, with the reason.
- **Protection:** root, system accounts and the session's own accounts can't be locked, disabled or deleted, nor can the last known viable administrator. Deleting or disabling a logged-in user, or one whose sessions cannot be read, is refused. All of this is re-checked inside `execute`.
- **Home removal is limited.** Only a home at the standard location (useradd's `HOME`/`<user>`) that no other account uses (its own home or one inside it) can be removed. Otherwise the option is disabled with the reason, and `execute` refuses a hand-built plan too. This keeps `userdel --remove` away from a home such as `/srv` or `/`.
- **Typed confirmation.** "Confirm Delete" stays disabled, and Enter does nothing, until the account name (and, with removal, the home path) is typed exactly. Cancelling is audited with the option that was selected.
- **Verification, no retry.** After running, the state is read again:
  - lock/unlock: password state;
  - disable/enable: expiry;
  - delete: whether the user entry and the home still exist.
  - Differences are reported. A failure says what is now true ("the account still exists; /home/bob still exists. Nothing was retried").
- **Audit:** `user.lock`, `user.unlock`, `user.disable`, `user.enable`, `user.delete` (details include `remove_home`), each linked to a `user_activity` row. Closing the chooser records nothing; declining a confirmation is recorded as `cancelled`.
- **Footer at 80 columns:** the Users-tab labels are short (`c New`, `l Lock`, `d Delete`) and `r` is listed only in `?` help, so `q Quit` stays visible.

## Stage 4.5: group membership and sudo

- **Commands:**
  - add: `usermod --append --groups GROUP -- USER`; the argument rule refuses `--groups` without `--append`, which would replace every supplementary group;
  - remove: `gpasswd --delete USER GROUP`;
  - sudo: the same two commands with `sudo`.
- **What is offered.** `g` lists only groups the user can be added to, or removed from. Excluded:
  - the blocked root-equivalent groups (`root`, `shadow`, `disk`, `kmem`);
  - the administrative groups (`sudo`, `admin`), which go through `s` instead;
  - the user's primary group and the groups they already belong to.
  - Privileged groups are labelled (`docker (root-equivalent)`, `adm (privileged)`), and their confirmation dialog is marked as dangerous.
  - The policy re-checks whatever was chosen, at planning and again inside `execute`.
- **sudo.** `s` reads the current membership and proposes grant or revoke.
  - Revoking from root, the session's account or the last known viable administrator is refused.
  - Grant warns that the user can then run any command as root, that PyOctopus does not verify effective sudo privileges, and that an account without a usable password cannot authenticate to sudo.
  - Revoke warns that open sessions may keep the sudo group until they log out (sudo's default `group_source` uses the session's group list), and that `/etc/sudoers.d` or `admin` can still grant sudo.
- **Timing.** Group changes apply from the user's next login; every group confirmation says so.
- **Audit names** follow the other account actions: `user.group_add`, `user.group_remove`, `user.sudo_grant`, `user.sudo_revoke`. These replace the Stage 4.1 names (`group.member_add` …), which no record had used. The group, `sudo` for the sudo actions, is stored in the audit details and the `user_activity` row.
- **Verification, no retry.** After running, the group file is read again and the user's membership compared with the expected result. Differences are reported; a failure says the membership is unchanged (or that it changed anyway).
- **Footer at 80 columns.** With five per-account keys, the Users tab shows them in a hint line (`c new  l lock  d delete  g groups  s sudo  ⏎ details`) instead of the footer. `?` help lists every key, and a test checks each hint key is documented.

## Stage 4.6: SSH public keys

Implemented as proposed and approved in Stage 4.1 ("Proposed SSH public-key design"), with no general-purpose file command.

- **One fixed helper, run as the target user** (`core/ssh_key_helper.py`):
  - Command: `sudo -n -u USER -- python3 -I -S -c <its exact source> list | add HASH | remove FINGERPRINT HASH`.
  - **Exact source only.** The `python3` argument rule accepts only that source, byte for byte.
  - **As a target user only.** The runner allows `python3` only through `as_user` (`sudo -n -u`), never as root, and `as_user` for nothing else. Root is refused as a target, and so is any account outside the human UID range.
  - **Standalone.** The helper is standard-library only, so it runs with `-I -S` without PyOctopus installed for that user. A rule test checks it imports nothing from PyOctopus and starts no processes.
- **File safety (inside the helper):**
  - The home comes from the password database.
  - Every step is opened relative to the previous directory with `O_NOFOLLOW`. A symlinked `~/.ssh` or `authorized_keys`, a non-regular file, a file owned by someone else, a group/world-writable home, or a file over 1 MiB is refused.
  - `~/.ssh` is created `0700` if missing and tightened to `0700` when changed. `authorized_keys` is written `0600` through an `O_EXCL|O_NOFOLLOW` temporary file, which is fsynced and renamed into place.
  - Every other line (comments, option lines, unreadable lines) is kept byte for byte.
  - Running as the user means the kernel confines any mistake to files that user could already change.
- **Stale views are refused.** Add and remove carry the SHA256 of the file content the administrator saw. A file changed in between is refused ("changed since it was shown"); nothing is retried.
- **Keys:**
  - **Accepted types:** `ssh-ed25519`, `ssh-rsa` (at least 2048 bits, with a warning below 3072), `ecdsa-sha2-nistp256/384/521` and the two FIDO `sk-` types. DSA is refused.
  - **Checks:** the binary key must match its declared type (Ed25519 length, ECDSA curve and point, RSA modulus). Private keys, several lines, control characters and key options (`command=`, `from=` …) are refused; `ssh-keygen` would accept options, so PyOctopus rejects them itself.
  - **Fingerprints:** SHA256, identical to `ssh-keygen -l` (tested against real keys).
- **Non-default key paths.** `sudo -n sshd -T -C user=USER,host=localhost,addr=127.0.0.1` (its own exact rule) reports the effective `AuthorizedKeysFile`, `Match` blocks included. If it is not `.ssh/authorized_keys .ssh/authorized_keys2`, the list and the confirmation warn that changes may have no effect. If `sshd` is not installed, that is said too.
- **Protection:**
  - Human accounts only.
  - Removing a key from the account running PyOctopus is refused, because it could cut off the administrator's own SSH access. Adding one is allowed.
  - Duplicates (same key, any comment) are refused.
  - Key options on a line being removed are pointed out.
- **Audit:**
  - Actions are `user.ssh_key_add` and `user.ssh_key_remove`, linked to `user_activity`.
  - Details hold the fingerprint, type, comment and the verification result. The key itself is never stored.
  - The recorded command abbreviates the helper as `<PyOctopus authorized_keys helper ID>` (the first 12 hex characters of its source's SHA256), not its full source. `AuditEntry.finish` and `record_cancelled` gained the small parameters needed for this.
- **Verification, no retry.** After a change the helper lists the file again; the key's presence, the `0600`/`0700` modes and ownership are checked and differences reported.
- **Tests never touch a real `~/.ssh`.** `ssh_sim` runs the real helper in-process against homes under `tmp_path`, and an automatic fixture makes the helper's own-home lookup fail in every non-VM test.
- **VM test fixes (found by running `pytest -m vm` on the VM desktop):**
  - On Ubuntu 24.04+, `usermod --unlock` on a password-less (`!`) account exits 0 but leaves it locked. PyOctopus's verification reports "not unlocked as expected", and the test now expects exactly that; a separate test does a real lock/unlock round trip on an account with a password.
  - `ssh.service` is socket-activated and inactive from the console, so the services test checks `systemd-journald.service` instead.

## Stage 5.1: Service Management (module 4)

- **A `systemctl` argument rule** (`core/command_rules.py`). `systemctl` had been allowlisted without one; it now runs only in fixed shapes:
  - the four listing forms the app uses (`--version`, the dashboard's `list-units --state=running,failed`, `list-units --all`, `list-unit-files`);
  - per unit, always `-- NAME[@INSTANCE].service`: `is-active`, `is-enabled`, `status --no-pager --lines=20`, `show --property=<fixed list>`, and the five changes `start`, `stop`, `restart`, `enable`, `disable`.
  - **Refused:** `mask`/`unmask`, `daemon-reload`/`daemon-reexec`, `isolate`, `reboot`/`poweroff`/`halt`/`kexec`, `kill`, `edit`, `set-property`; targets, sockets and wildcards; bare templates (`getty@.service`); extra flags (`--now`, `--force`, `--user`, `-H`); several units at once.
  - `validate_service_unit` allows systemd's escapes (`\x2d`) and caps names at 255 characters.
  - Preflight's firewalld check now uses the strict form `is-active -- firewalld.service`.
- **Policy** (`services/service_policy.py`, pure functions):
  - **Protected services** can never be stopped or disabled. That is the list in the requirements (journald, logind, udevd, dbus, polkit, NetworkManager, networkd, resolved, ssh, sshd, gdm, getty@tty1) plus `dbus-broker`, `gdm3` (Debian's name), `systemd-user-sessions` and every `user@…` / `user-runtime-dir@…` instance, since each would cut off logins or sessions.
  - Restarting a protected service is allowed after a **HIGH RISK** warning. For sshd: existing sessions survive, but a bad configuration could block new logins, so run `sudo sshd -t` first. Stopping it would block every new login, which is why stop is refused and restart is not.
  - **No-op and impossible actions are refused with the reason:** starting an active unit, stopping an inactive one, restarting an inactive one (use start), and units that refuse manual start/stop (`CanStart`/`CanStop`).
  - **Boot changes** apply only to `enabled` ↔ `disabled`. `static`, `indirect`, `generated`, `transient`, `alias`, `linked`, `enabled-runtime`, `masked` and `bad` are explained instead. Masked and not-loaded units are never changed (PyOctopus does not unmask).
- **Plan → confirm → execute** (`services/service_admin.py`):
  - The same pattern as account changes. The plan reads `systemctl show`. `execute` reads it again and re-checks the policy, checks that sudo is still authenticated, runs the command once (never retried), then reads the state again: a transition that did not happen is reported, and so is a failure that changed the state anyway.
  - **Audit:** `service.start` / `stop` / `restart` / `enable` / `disable` (module `services`), with the before and after states in the details. A declined confirmation is recorded as `cancelled`; closing the chooser records nothing.
- **Listing.** `list-units --all` (loaded units) is merged with `list-unit-files` (boot states), so a disabled service that is not loaded still appears, as `not-loaded`. Reading needs no sudo; `systemctl status` exits 3 for inactive units and its output is still shown.
- **UI** (`ui/screens/services.py`):
  - A filterable table with protected units in bold, a details view, the `s` chooser (refused actions disabled, with the reason) and the `e` toggle. The hint line `/ filter  s start/stop  e boot  ⏎ details  r refresh` fits 80 columns, and `?` help lists the keys.
  - **Initial focus.** The view opens with focus on the table, not the filter: the app's `_focus_first` now honours a view's `initial_focus`. Otherwise the filter would take the next number key as text.
  - A method named `_render` clashed with Textual's internal `Widget._render` and was renamed.
- **Tests.**
  - `systemd_sim` is a stateful fake `systemctl` that answers only shapes the rule accepts and requires sudo for changes.
  - The VM tests in `tests/integration/test_vm_services.py` are read-only: they list, read and build plans, but never change a service.

## Stage 6.1: Firewall Management (module 5)

- **A `ufw` argument rule.** `ufw` had been allowlisted without one; the dashboard's `ufw status` keeps working. The rule allows:
  - **read-only:** `status`, `status verbose`, `status numbered`, `app list`, `--version` and `show added`. The last is needed because `ufw status numbered` lists no rules while UFW is inactive, so it is the only way to check for an SSH rule before enabling;
  - **changes:** `--force enable`, `disable`, `allow|deny|limit PORT/PROTO`, `allow|deny|limit from SOURCE to any port PORT proto PROTO` and `--force delete N`.
  - Every value must already be in canonical form (no leading zeros, upper case or uncanonical networks), so what is confirmed is exactly what runs.
  - **Refused:** `reset`, `default`, `route`, `logging`, `insert`, `reload`, `reject`, app profiles, port ranges, comments, unprefixed `delete`/`enable` (which would prompt), `0.0.0.0/0` / `::/0`, and any other flag.
- **Validators:** firewall action (allow/deny/limit), rule number (1–9999) and source (canonical IPv4/IPv6 address or network, never "everywhere"). The existing port and protocol validators are reused.
- **SSH anti-lockout** (`services/firewall_policy.py`, pure functions):
  - **The SSH port comes from `sshd -T`.** It uses the existing `sshd` rule with `user=root`, so the check is not hard-wired to 22. If the port can't be read, 22 is assumed and the view says so; if sshd is not installed there is nothing to protect.
  - **A rule "allows SSH"** when it is ALLOW or LIMIT for incoming traffic to `OpenSSH`, `Anywhere`, or a TCP/unqualified port, list or range that includes the SSH port, from any source.
  - **Enable.** Enabling while incoming traffic is denied by default and no saved rule allows SSH is allowed, but with a HIGH RISK warning. Existing sessions usually survive; new ones are blocked.
  - **Delete.** While UFW is active, deleting the last rule allowing SSH for IPv4, or the last for IPv6, is refused. ufw lists the two families as separate numbered rules, so deleting only the IPv4 one would still lock out IPv4 administrators.
  - **Deny.** Adding a `deny` on the SSH port is a HIGH RISK warning: ufw applies the first matching rule.
- **No-ops and duplicates.** Enabling an active firewall, disabling an inactive one and adding an existing rule are all refused. Duplicates are compared by action, port, protocol and source, including saved rules while UFW is inactive.
- **Rule numbers shift.** A delete plan remembers the rule text, and `execute` refuses if rule N is no longer that rule. Deleting by number is limited to an active firewall, because inactive rules have no numbers.
- **Plan → confirm → execute → verify:**
  - `execute` checks sudo, re-reads the firewall and re-checks the policy, runs the command once (never retried), invalidates the dashboard's cached live state, and re-reads to verify the change took effect.
  - **Audit:** `firewall.enable`, `firewall.disable`, `firewall.rule_add`, `firewall.rule_delete`, with the rules before and after in the details, plus a row in the existing `firewall_actions` table (operation, port, protocol, source, rule text). Declined confirmations are `cancelled`.
- **Reading needs root.** `ufw status numbered`, `ufw show added` and `sshd -T` run only when sudo is already authenticated: when the view is shown, on `r`, after authenticating and after a change, never polled. Without sudo the view shows the default policies from `/etc/default/ufw` (world-readable).
- **The `a` key.** The app's "authenticate sudo" key is also the firewall's "add rule" key. The view's `check_action` enables add-rule only while sudo is authenticated, so before that `a` still authenticates and afterwards it adds a rule.
- **Tests.** `ufw_sim` is a stateful fake `ufw` (and `sshd -T`) that accepts only the rule's shapes, requires sudo, and lists IPv4 rows before IPv6 like ufw. The VM tests in `tests/integration/test_vm_firewall.py` are read-only.

## Stage 7.1: Security posture scan and SSH login monitoring (module 6)

- **Scope.** This stage covers two of module 6's three capabilities: configuration checks with recommendations, and SSH login monitoring with brute-force detection. Administrator-initiated IP blocking was added in Stage 7.2 (below).
- **Read-only by construction** (`services/security_audit.py`):
  - The scanner reads files under an injectable `root`, so tests use a fake host tree and never read the real `/etc`, `/proc` or `/sys`.
  - The only commands are `sshd -T` (the existing `user=root` shape), `ufw status`, and one new `journalctl` shape.
  - Every remediation is text for the administrator to review and run. PyOctopus applies none of them.
- **A `journalctl` argument rule.** It accepts exactly `--unit=ssh.service --unit=sshd.service --since=-24h --output=short-iso --no-pager --quiet`. Maintenance options (`--vacuum-*`, `--rotate`, `--flush`, `--setup-keys`, …), `--follow` and any other shape are refused before anything runs.
- **Findings.** Each has:
  - a severity (FAIL, WARN, INFO, PASS) and a category (SSH, Network, Accounts, Kernel, System);
  - the observed value, the recommended value, why it matters, and the remediation.
  - They are sorted worst first. Missing files, missing privileges and unreadable sources become INFO findings or notes, never errors.
  - PASS findings carry no remediation.
- **SSH settings.**
  - **With sudo**, the effective values come from `sshd -T`, which resolves `Include`, drop-ins and defaults exactly as sshd does.
  - **Without sudo**, `/etc/ssh/sshd_config` and its `Include` files are parsed: the first value wins, `Match` blocks end the global section, and unset keywords take the OpenSSH defaults. A drop-in that only root can read is reported in a note (its values are then missing), and authenticating gives the effective values.
  - **Severity:** `PermitRootLogin yes` and `PermitEmptyPasswords yes` are FAIL. `prohibit-password` is WARN: key-only, but still a direct root login. `PasswordAuthentication yes`, `MaxAuthTries` above 4 and `X11Forwarding yes` are WARN.
- **Login monitoring.**
  - **Source.** `/var/log/auth.log` is read when the user is in `adm`; otherwise the journal, unprivileged first, then with sudo if that returned nothing. Both ISO (Ubuntu 23.10+, `short-iso`) and traditional syslog timestamps are parsed. Rotated logs are not read; the scan says so.
  - **Counting.** Every `Failed …` line is one attempt. An `Invalid user` connection counts once only if no `Failed …` line follows for the same address and port, as happens on key-only servers. Source addresses must parse as IP addresses, because log lines contain attacker-chosen user names.
  - **Brute force.** A source with at least `failed_ssh_attempts` failures (default 5) within any sliding `failed_ssh_window_minutes` window (default 10, both from the existing settings) is WARN. A successful login from that source after its burst started is FAIL: the password may have been guessed.
  - **Events.** Detections go into the existing `security_events` table. The fingerprint `ssh_bruteforce:IP:BURST_START` makes re-scans idempotent. Severity is `high`, or `critical` after a successful login.
- **Network.**
  - **Firewall state.** The live UFW state (sudo) gives PASS or FAIL. With only `ufw.conf` readable, `ENABLED=yes` is INFO, because the live state is unconfirmed, and `ENABLED=no` is FAIL.
  - **Default policy.** A default incoming policy of `allow` is FAIL.
  - **Listeners.** These are read from `/proc/net/{tcp,tcp6,udp,udp6}`, not `ss`, so no new command is needed. A sensitive service (databases, SMB/NFS, RDP/VNC, Redis, Docker API, …) listening on all addresses is FAIL without an active firewall and WARN with one.
- **Accounts and files.**
  - Accounts come from the existing `AccountReader`. An extra UID 0 account is FAIL; a system account with a shell from `/etc/shells` is WARN.
  - File ownership and mode come from `lstat`: not root-owned, group/world-writable, a world-readable `/etc/shadow`, or a symlink is FAIL.
- **Kernel and AppArmor.**
  - These are read from `/proc/sys` and `/sys/module/apparmor`.
  - Disabled ASLR and missing symlink/hardlink protection are FAIL; partial ASLR, IP forwarding and accepting redirects are WARN. Forwarding is often intentional (Docker, VPN), and the rationale says so.
- **Scans are on demand.** A scan runs when the view is first shown, on `r` and after sudo authentication (when next shown, if another module is open). It never runs on a timer, since each scan is audited and, with sudo, each command is logged by sudo.
- **Audit.** Every scan is audited as `security.scan` in module `security`. The details hold the counts per severity, whether sudo was used, and the IDs of the failed checks.
- **Dashboard.** The "SSH login failures" tile now shows the latest scan's failed-login count and brute-force sources. It does not read the log itself every 2 seconds.
- **UI** (`ui/screens/security.py`):
  - A summary line ("X passed · Y warnings · Z failed · N info", the scan time and whether sudo was used), then the notes.
  - The hint line `/ filter  ⏎ details  r re-scan`, a filter, and the table (Severity, Category, Check, Status / value).
  - Enter opens a scrollable details dialog.
  - Focus starts on the table, and it fits 80×24.
- **Tests.**
  - `make_security_root` in `tests/conftest.py` builds the fake host tree, including a burst of failed logins.
  - `tests/integration/test_vm_security.py` is VM-only and read-only: it checks that file metadata is unchanged after a real scan and compares results with `ufw status` and `/proc`.

## Stage 7.2: Administrator-initiated IP blocking (module 6)

- **Command shape: `ufw prepend deny from ADDRESS`, not `ufw insert 1 …`.** The installed ufw 0.36.2 (`ufw/frontend.py`) numbers IPv4 rules before IPv6 rules and rejects a position outside the address's own family:
  - `insert 1` for an IPv6 address fails with "Invalid position '1'" whenever any IPv4 rule exists. That is the normal case, since `allow 22/tcp` creates one rule per family.
  - `insert 1` for IPv4 fails when only IPv6 rules exist, and both forms fail on an empty ruleset.
  - `prepend` puts the rule first in its own family in every case (empty, inactive, IPv4 or IPv6). It does not depend on rule numbers, so the rules cannot shift between planning and execution. `insert` remains refused completely.
- **The argument rule** accepts exactly `prepend deny from ADDRESS`, where ADDRESS must already be in the canonical form `validate_block_address` returns. That rules out:
  - networks, `any`, `0.0.0.0` / `::`, loopback, multicast, IPv4-mapped and scoped (`%eth0`) addresses;
  - upper-case or uncompressed IPv6, and any `to`/`port`/`proto` suffix.
  - The runner applies the same validator, so a refused address never starts a process.
- **Policy** (`check_block`, pure):
  - **Own session.** The address of PyOctopus's own SSH session (from `SSH_CONNECTION`/`SSH_CLIENT`, or an injectable value) is refused. ufw's `before.rules` keep established connections, so the session itself survives, but any reconnection would be blocked.
  - **Already blocked.** An existing DENY/REJECT of all incoming traffic from exactly that address is refused as a duplicate. This works on running rules and, while UFW is inactive, on saved rules (`ufw show added`).
  - **IPv6 off.** IPv6 addresses are refused while `/etc/default/ufw` has `IPV6=no`.
  - **Warnings:**
    - the rule goes first and blocks every port, SSH included;
    - a user is currently logged in from that address (it may be a guessed password, so this is a warning, not a refusal);
    - the address is in a local network (RFC 1918, CGNAT, link-local, ULA; not Python's `is_private`, which includes the documentation ranges);
    - UFW is inactive, so the rule is saved and applies once enabled.
- **Pipeline.** `FirewallAdmin.plan_block_ip` → `ConfirmDialog` showing the exact `sudo -n -- ufw prepend deny from ADDRESS` → `execute` → verify:
  - `execute` re-reads the firewall and re-checks the policy, including a fresh SSH-client check;
  - it runs the command once and invalidates the cached UFW state;
  - it then verifies that a matching deny rule exists.
  - **Audit:** `firewall.block_ip` in module `firewall`, plus a `firewall_actions` row (`deny`, `in`, protocol `any`, source address). Declined confirmations are `cancelled`.
- **Security view.**
  - **Findings carry `source_ips`.** Failed-login and brute-force findings list their offending addresses (most failures first, compromised sources first), so the UI never parses display text.
  - **Choosing the address.** `b` plans directly when the selected finding has one offender. Otherwise it opens a prompt pre-filled with the first offender, or an empty prompt.
  - **Without sudo**, `b` shows a notification saying to press `a` first. Unlike `a` in the Firewall view, `b` has no app-wide meaning to fall through to, so disabling it silently would do nothing visible.
  - **After a successful block**, the view re-scans.
- **Tests.**
  - `ufw_sim` implements `prepend` (first in its family).
  - The VM test only plans a block of a TEST-NET address and checks that `ufw status numbered` is unchanged and nothing was audited.

## Stage 8.1: Audit & Reporting (module 7)

- **Search, not a second log.** The view reads the existing `audit_logs` table and its linked `firewall_actions`, `user_activity` and `reports` rows (`services/reporting.py`). Nothing new is recorded except exports.
  - **The filter is one text field (`/`)**, so the 80-column hint line needs no extra keys:
    - free words must all match (case-insensitive) module, action, target, actor, outcome, command, message, the JSON details or a linked row (a username, group, rule text or source address);
    - tokens narrow further: `module:`, `outcome:` (`failed` = `failure`), `since:30m|24h|7d|DATE` and `until:DATE` (a whole local day).
    - An unknown module, outcome or date is shown in the summary, and the last valid result stays on screen.
  - **SQL.** Everything is bound parameters; `%`, `_` and `\` in typed words are escaped, so they match literally. Linked rows are fetched in chunks of 500 ids, below SQLite's variable limit.
  - **Refresh.** Every 5 seconds while visible, on `r`, and as the filter changes. A result for text that is no longer in the field triggers one more read, so fast typing is never left showing stale rows.
  - **Limits.** The view shows the newest 500 matching entries and says when more match. Exports include up to 50 000.
- **Details (`Enter`).** The full record:
  - UTC and local times, actor, privilege mode, outcome, return code and message;
  - the exact command as stored after execution (`sudo -n -- …`, shell-quoted), the pretty-printed JSON details, and the linked rows.
  - Malformed stored JSON is shown as text, not hidden.
- **Reports.** One report combines:
  - the filtered audit trail with linked rows and outcome counts;
  - the latest security scan of the session (its FAIL and WARN findings);
  - security events and system alerts (warnings and errors, without preflight notices) of the same period.
  - **Formats:**
    - **JSON** has sorted keys and a fixed layout, so the same data and clock always give the same file.
    - **CSV** has one row per entry. Cells starting with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` (spreadsheet formula injection), and control characters become visible escapes.
    - **Markdown** escapes `|`, `` ` `` and `\` and removes line breaks in cells.
  - The report is built before the export's own audit entry is written, so it never lists itself.
- **Export paths** (`resolve_export_path`):
  - **Where.** A bare file name goes to the reports directory (`~/.local/share/pyoctopus/reports`, created 0700). Otherwise the canonical (symlink-resolved) directory must be under the home directory, `/tmp` or the reports directory.
  - **Refused:**
    - `..`, `~otheruser`, control characters, hidden file names and a directory instead of a file;
    - an extension that does not match the format (a missing one is added);
    - `~/.ssh` and `~/.gnupg`, even through a symbolic link.
    - **Existing targets** (file, directory or symbolic link) are refused: nothing is ever overwritten.
  - Validation happens in the dialog, so a bad path is corrected there and is not audited, since nothing was attempted.
- **Atomic, shell-free writing** (`write_atomically`):
  - The directory is opened with `O_DIRECTORY|O_NOFOLLOW`. The data goes to a hidden temporary file created relative to that descriptor with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600, and is `fsync`ed.
  - The file is then hard-linked to the final name, which fails instead of replacing a file created in the meantime, and the directory is `fsync`ed. The temporary name is always removed.
  - A reader therefore sees either no report or the complete one.
- **Audit.**
  - Each export is `audit.export` in module `audit`: target = the path; details = format, filter, path, row count, size and SHA-256.
  - It is also a `reports` row (`audit_activity`, format, period, path, summary, SHA-256) linked to the audit entry and shown in its details.
  - A write failure (e.g. a full disk) is audited as `error`.
- **Tests.** `app_context` allows exports only under a fake home and fake `/tmp` in `tmp_path`. The VM test copies the real database with SQLite's backup API from a read-only connection and exports the copy to `tmp_path`, so the real database and host configuration are not modified.

## Stage 8.2: Setting passwords (with re-authentication) and managing groups

This revises a Stage 4.1 decision ("password setting outside PyOctopus") at the user's request, under one condition: before any password is set, the administrator must prove who they are.

- **How a password is set (`p`, and the offer after creating a user):**
  - After the confirmation dialog, which shows `sudo -k -- passwd -- USER`, the TUI is suspended, exactly as for `a`. The command runs attached to the real terminal.
  - **`-k` with a command makes sudo ignore cached credentials for that one command.** This is documented for both classic sudo and sudo-rs. So sudo always asks for the administrator's own password, even right after `a`. Then passwd asks for the new password twice.
  - Nothing is captured and no password is ever passed as an argument or on stdin, so PyOctopus never sees, stores or logs either password. The audit trail records only the command, the outcome and the resulting password state (`P`).
- **The identity check must be real.** Before planning, and again just before running, PyOctopus runs `sudo -n -k -- true`:
  - "a password is required" means sudo will ask;
  - success means sudo would not ask (a NOPASSWD rule, or running as root). Setting the password is then **refused**, because the identity cannot be confirmed, and the message gives the manual command instead;
  - an unclear answer is also refused.
  - **Limitation:** the probe checks the rule for `true`. A NOPASSWD rule written for `passwd` alone would not be detected.
- **The shape is interactive-only.** `passwd -- USER` is not in `ARGUMENT_RULES`, so `CommandRunner.run` (captured, non-interactive) refuses it. It is in a separate `INTERACTIVE_RULES` table used only by `run_reauthenticated`, which never runs as root and returns no output.
- **Policy.**
  - Human accounts only: root, system accounts and unknown accounts are refused.
  - **Warnings** in the dialog:
    - the account is yours, or an administrator's;
    - its password is locked (a new password also unlocks it);
    - it has no password yet;
    - it is disabled (expired), so it still cannot log in.
  - **Outcome.** Interrupting (Ctrl+C) is recorded as `cancelled`, a 5-minute timeout as `timeout`. A failure (wrong sudo password, mismatched or rejected new password) is reported without retrying. Success is verified with `passwd --status`.
- **Groups (`c` / `d` on the Groups tab).**
  - **Create:** `groupadd -- GROUP` with no GID or other option, so groupadd assigns the next GID in GID_MIN..GID_MAX (now read from login.defs). It is refused when:
    - the name is invalid or reserved;
    - the group exists, locally or in any NSS source;
    - a user has that name.
  - **Delete:** `groupdel -- GROUP` (never `-f`), after typing the group name. It is refused for:
    - protected names (sudo, adm, docker, root, shadow …);
    - GIDs outside GID_MIN..GID_MAX;
    - any user's primary group;
    - a group whose GID changed since it was shown.
    - Supplementary members are listed, as is the note that files keep the old GID.
  - **The argument rules** accept exactly those two shapes, and refuse the protected names too, so a corrupted plan never runs.
- **Database migration 0003.** `user_activity` gains the `password_set` operation. `username` may be NULL, but only for `group_create` / `group_delete` rows, which record the group in `group_name`. Rows are copied unchanged, as in 0002.
- **Audit.** The actions are `user.password_set`, `group.create` and `group.delete`, in module `users`, with linked `user_activity` rows. Audit & Reporting shows and exports them like every other action.

## Local authentication failures in the Security scan (module 6)

- **What it covers.** Failed password attempts on the machine itself: `su`, `sudo`, the text console, the login screen and polkit. SSH is left out, because the SSH checks already count it. Any other network login (one whose PAM line names a remote host in `rhost=`) is left out too.
- **Where the lines come from.**
  - `/var/log/auth.log` is read once per scan and shared with the SSH checks.
  - If it can't be read, the scan falls back to the journal's auth and authpriv facilities: `journalctl SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 --since=-24h --output=short-iso --no-pager --quiet`. That is a second exact, read-only shape in the `journalctl` argument rule. It runs unprivileged first, then with sudo.
- **Counting each attempt once.**
  - Each PAM `authentication failure` line is one attempt.
  - `su` also logs `FAILED SU (to X) Y`, and classic `sudo` logs `N incorrect password attempts`. These count only for attempts that have no PAM line with the same program, user and account in the 5 minutes before. This avoids double counting while still working when PAM logs elsewhere.
  - sudo-rs (Ubuntu 25.10+) is covered through its PAM lines.
- **Who and what.**
  - Each failure is shown as `user -> account tried`: the `ruser=` of the PAM line, else its `logname=`. When the user tried their own password (sudo), it is shown once, as `msd`.
  - Attempts at the login screen or text console have no source user. They are grouped as `(login screen)` or `(text console)`.
- **Severity.**
  - `Failed local logins (24 h)` is INFO: the count and the top three pairs, with a breakdown by program.
  - `Repeated local failures (24 h)` is WARN when one user fails at least `failed_ssh_attempts` times within `failed_ssh_window_minutes`. These are the same thresholds as SSH: 5 within 10 minutes.
  - A burst is stored in `security_events` (`local_auth_failures`, medium, `src_ip` NULL, idempotent by fingerprint). There is no pop-up: the finding appears on the next scan.
- **No blocking.** Local attempts have no IP address. These findings carry `blockable=False`, so `b` refuses before the sudo check and explains why. The remediation points to User & Access instead: `l` locks the password or disables the account, and `d` deletes it.

## sudo credentials that expire while PyOctopus runs

- **The problem.** PyOctopus checked sudo once, when `a` was pressed, and then trusted that answer. sudo forgets the password after its timestamp timeout (about 15 minutes), so the header could say `user + sudo authenticated` for hours while every privileged read or action was quietly refused.
- **How it is detected.**
  - When sudo refuses a privileged command because it needs a password, `CommandRunner.run` already marks the result `DENIED`. It now also calls `runner.on_sudo_refused` (see `_SUDO_DENIED_MARKERS`).
  - `AppContext.sudo_refused` sets `sudo_cached` to False under a lock, and tells its listeners once per change (authenticated → not authenticated).
  - **No extra sudo calls are made to check.** Polling with `sudo -n true` would write a line to the auth log every time. `sudo -v` would also keep the credentials alive forever, which would defeat sudo's timeout. The refusal itself is the evidence.
  - While the Dashboard is open, the live firewall read (every 30 s) notices an expiry within about half a minute. Elsewhere, it is noticed at the next privileged read or action.
- **What the interface does.**
  - The app's listener posts a thread-safe `SudoExpired` message. It never blocks the worker thread that saw the refusal, so a worker can't hang while the app shuts down.
  - On the UI thread it updates the header, refreshes the Dashboard and Firewall views, and re-scans Security when visible. It shows one warning: "press 'a' to authenticate again".
  - User & Access drops the password and expiry values it read with sudo at once, so they are never shown as current. A read that raced with the expiry (some of its commands were refused) is discarded rather than shown as "unavailable".
  - A security scan during which sudo expired is labelled "(no sudo)", with a note.
  - The check that `a` itself makes (`sudo -n -- true` after `sudo -v`) is not treated as an expiry: `a` reports its own result.

## Effective permissions in the user details (User & Access)

- **What it shows.** `Enter` on a user now has an **Effective permissions** section, which replaces the old "group membership is not proof of sudo (unverified)" note.
  - **Sudo rules:** what sudo itself says the account may run, from `sudo -n -l -U USER` (sudo-rs 0.2.13 supports `-l` with `-U`, checked on the evaluation VM).
    - Defaults sections are left out.
    - `(ALL) ALL`-style rules are labelled "full administrator", and NOPASSWD rules "without a password".
    - "none: sudo refuses this account" when sudo says the account is not allowed.
    - Without sudo it says "needs sudo (press 'a')". A failed or unrecognised read shows the error.
    - All text is sanitised.
  - **Group capabilities:** plain-language notes for sensitive memberships:
    - `adm` / `systemd-journal`: log access;
    - `docker` / `lxd` / `incus-admin` / `libvirt`: root-equivalent control;
    - `sudo` / `admin`: the default sudo rule;
    - `root` / `shadow` / `disk` / `kmem`.
  - **Can authenticate:** whether a locked password or an expired account currently stops the account (logins, `su`, its own `sudo`), plus a note for `nologin` shells.
- **How the rules are read.**
  - `sudo` stays off the allowlist of `CommandRunner.run()`. Only the dedicated `CommandRunner.list_sudo_rules(user)` runs it, after `command_rules.sudo_list`, which accepts exactly `-l -U USER` with a canonical username (no command, `-u`, `-g`, `-ll` or other option).
  - It runs as the administrator, with cached credentials, never prompting.
  - Listing output can say that the *listed* user "is not allowed to run sudo", so only the missing-credentials messages count as sudo refusing the administrator.
  - The read happens in a thread once the details modal is open ("reading…" until then). It is read-only and not audited, like the password and expiry reads; sudo logs it.
- **Future work: delegated roles.** Granting a user only some administrative commands (for example "may restart services") belongs in validated drop-in files in `/etc/sudoers.d/`, written through `visudo -cf` with anti-lockout checks, and not in permissions inside PyOctopus. A user with sudo can always bypass an in-app permission from a terminal. A sudoers mistake can lock every administrator out, so this is left for future work.

## ServAnvil ideas deliberately not adopted

- **Running the whole application as root.** It conflicts with least privilege.
- **Undo derived from audit records.** It is not in the approved scope, and inverse commands are risky.
- **Editing `sshd_config` in place.** ServAnvil writes the file directly, without `sshd -t` validation. PyOctopus only checks the effective SSH configuration (`sshd -T`) and never edits it.
- **firewalld and RHEL-specific paths.**
