# PyOctopus

A terminal-based Linux administration system with integrated security management features, for single-host Ubuntu and Debian systems. Final Year Project.

**Status: Stage 8.2.** All seven modules are built. Stage 8.2 adds setting passwords (sudo asks for your own password first) and creating or deleting groups in User & Access. Audit & Reporting (module 7) adds a searchable audit trail with each record's linked firewall, user and report rows, and exports JSON, CSV or Markdown reports. Security (module 6) covers its three planned capabilities: a read-only security posture scan (SSH, network, accounts, kernel and AppArmor checks, each with a severity, the recommended value and the remediation), SSH login monitoring with brute-force detection, and administrator-initiated blocking of an offending IP address through the firewall. Firewall Management (module 5) is in progress: UFW status, numbered rules, adding and deleting rules, and turning the firewall on/off, with SSH anti-lockout protection. Service Management (module 4) is in progress: systemd services can be inspected, started, stopped, restarted, enabled and disabled. User & Access Management (module 3) covers all seven required capabilities: account information; creating, locking/unlocking, disabling/enabling and deleting local users; group membership; sudo-group membership; and SSH public keys. Modifying an account's comment or login shell is not exposed in the interface yet.

- **Done:** the foundation (database, audit trail, command runner, validation), the **Dashboard** (CPU, memory, disk, active users, running services, firewall state and overall system health) and **System Monitoring** (CPU, memory, disks, network, connections, processes, sessions, and confirmed process termination).
- **In progress (Stage 4):** **User & Access** — a Users and Groups screen (UIDs, groups and memberships, homes, shells, human/system accounts; password lock and expiry state when sudo is authenticated), a details view, **user creation** (`c`), **password lock/unlock and account disable/enable** (`l`) and **deletion** (`d`: type the account name; the home directory is kept unless you opt in and type its path), **group membership** (`g`), **sudo-group membership** (`s`) and **SSH public keys** (`k`: list, add one pasted public key, remove one; done by a fixed helper running as that user). Every change shows the exact command, asks first and is audited.
- **In progress (Stage 5):** **Service Management** — a filterable list of systemd services (load, active and sub state, boot state, description), details (`systemctl show` and `status`), start / stop / restart (`s`) and enable / disable at boot (`e`). Protected core services (journald, logind, udev, D-Bus, polkit, networking, sshd, the display manager, tty1 …) cannot be stopped or disabled; restarting them needs confirming a high-risk warning.
- **In progress (Stage 6):** **Firewall** — UFW status, default policies and the SSH port; a filterable list of numbered rules (rules that allow SSH are marked); add `allow`/`deny`/`limit` rules for a port and protocol, optionally from one address or network (`a`); delete a rule (`d`); turn the firewall on/off (`t`). Deleting the last rule that allows SSH while UFW is active is refused, and enabling UFW without one carries a high-risk warning.
- **In progress (Stage 7):** **Security** — a read-only scan with PASS / WARN / FAIL / INFO findings: SSH settings (`PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`; effective values from `sshd -T` once sudo is authenticated), failed SSH logins of the last 24 hours and brute-force sources (from `/var/log/auth.log`, or the journal), failed local logins (`su`, `sudo`, the text console and the login screen, shown as `user -> account tried`; WARN when one user fails 5+ times within 10 minutes), UFW state and default incoming policy, sensitive services listening on all addresses, extra UID 0 accounts, system accounts with a login shell, permissions of `/etc/passwd`, `/etc/shadow` and `/etc/ssh/sshd_config`, kernel hardening settings and AppArmor. `Enter` shows why a finding matters and how to fix it; PyOctopus does not apply the fix. **Blocking an address** (`b`, Stage 7.2) adds `ufw prepend deny from ADDRESS`, first among the rules of its address family, through the Firewall module's confirm-and-audit pipeline; your own SSH connection's address, loopback, networks and duplicates are refused.
- **In progress (Stage 8):** **Audit & Reporting** — the audit trail newest first, with outcome counts; a filter (`/`) of words plus `module:`, `outcome:`, `since:` (`30m`, `24h`, `7d` or a date) and `until:` tokens; the full record (`Enter`) with the exact command, details and linked firewall / user activity / report rows; and an export (`e`) of the filtered entries, the latest security scan, security events and system alerts as JSON, CSV or Markdown. Reports are saved, never overwriting, as private (0600) files in `~/.local/share/pyoctopus/reports/` or under your home directory or `/tmp`; each export is audited with the file's SHA-256.

Module numbers (1–7, also the shortcut keys) are not development stages: Dashboard and System Monitoring (modules 1 and 2) were built in Stage 3.

## Requirements

- Ubuntu 24.04+ or Debian 12+ (both ship Python 3.11 or newer; Ubuntu 22.04 ships Python 3.10 and is not supported) (developed on Ubuntu 26.04, evaluated on an Ubuntu Server 24.04 VM)
- Python 3.11 or newer
- An ordinary user account that is a member of `sudo` (for administrative actions) and `adm` (for reading system logs)

## Install

```bash
cd pyoctopus
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Run

```bash
.venv/bin/pyoctopus               # start the TUI
.venv/bin/pyoctopus --preflight   # print environment checks and exit
.venv/bin/pyoctopus --db /tmp/test.db --debug
```

Run PyOctopus as your normal user, **not** with `sudo`. When an action needs root, PyOctopus runs that one command through `sudo -n`. Press `a` to authenticate: the interface suspends, `sudo` itself asks for your password on the real terminal, and PyOctopus never sees the password. sudo forgets the password after a while (about 15 minutes); the next time it refuses a command, PyOctopus switches the header back to `sudo not authenticated`, drops the password and expiry values it read with sudo, and asks you to press `a` again.

PyOctopus opens straight onto the Dashboard and is fully usable from the keyboard; the mouse is optional (click modules, tabs and buttons; scroll tables). The footer shows the keys that apply where the focus is, and `?` lists them all.

| Key | Action |
|---|---|
| `1`–`7` | Open a module (focus moves into it) |
| `↑` `↓` `Enter` | Module menu: move / open the highlighted module |
| `Esc` | Leave the process filter, or return to the module menu; cancels dialogs |
| `Tab` / `Shift+Tab` | Move focus between areas |
| `[` / `]` | System Monitoring: previous / next section · User & Access: Users / Groups tab |
| `/` | System Monitoring: filter processes · User & Access: filter the current tab |
| `Enter` | User & Access › Users: details of the selected account, with **Effective permissions**: the sudo rules sudo itself reports (`sudo -n -l -U USER`, once sudo is authenticated), what its sensitive groups allow (`adm` / `systemd-journal` logs, `docker` / `lxd` / `incus-admin` / `libvirt` root-equivalent), and whether a locked password or an expired account stops it authenticating |
| `r` | User & Access: refresh (re-reads password and expiry state when sudo is authenticated) |
| `c` | User & Access › Users: create a local user (needs sudo; asks for confirmation) |
| `l` | User & Access › Users: lock / unlock the password, disable / enable the account |
| `d` / `Delete` | User & Access › Users: delete the account (typed confirmation) |
| `g` | User & Access › Users: add to / remove from a supplementary group |
| `s` | User & Access › Users: grant / revoke membership of the sudo group |
| `k` | User & Access › Users: SSH public keys (`a` add, `d` remove in the key list) |
| `p` | User & Access › Users: set a password. The screen is suspended and `sudo -k -- passwd -- USER` runs on the terminal: sudo asks for **your** password first (cached credentials are ignored), then passwd asks for the new one twice. PyOctopus never sees either. Also offered right after creating a user |
| `c` / `d` | User & Access › Groups: create a group (`groupadd`) / delete the selected group (`groupdel`, type its name; system groups and users' primary groups are protected) |
| `/` | Service Management: filter. Plain words match any column (name, states, description); `active:`, `sub:`, `load:` and `boot:` match that column exactly and combine, e.g. `active:failed`, `boot:enabled active:inactive`, `snap active:active` |
| `s` / `e` | Service Management: start / stop / restart · enable / disable at boot (needs sudo; asks first) |
| `a` / `d` / `t` | Firewall: add a rule · delete the selected rule · turn the firewall on/off (needs sudo; before authenticating, `a` authenticates) |
| `/` `Enter` `r` | Security: filter findings · details (risk, current vs recommended, remediation) · re-scan |
| `b` | Security: block an IP address — the selected finding's offending address, or one you type (needs sudo; shows the exact `ufw prepend deny from …` command and asks first). Local-login findings have no address: `b` refuses and points to locking the account in User & Access |
| `/` `Enter` `e` `r` | Audit & Reporting: filter (words, `module:` `outcome:` `since:` `until:`) · full record · export a report · refresh |
| `s` / `t` | System Monitoring › Processes: change sort / terminate the selected process (asks for confirmation) |
| `←` `→` `Enter` / `y` `n` | Dialogs: choose a button and press it / confirm or cancel (Cancel is selected first) |
| `a` | Authenticate sudo |
| `?` | Keyboard help |
| `q` | Quit |

## Files

| Path | Contents |
|---|---|
| `~/.local/share/pyoctopus/pyoctopus.db` | SQLite database (audit trail, events, reports); mode 0600 |
| `~/.local/state/pyoctopus/pyoctopus.log` | Diagnostic log; mode 0600 |
| `~/.local/share/pyoctopus/reports/` | Exported reports (default location); directory 0700, files 0600 |

## Tests

```bash
.venv/bin/python -m pytest               # unit, database and UI tests (no system changes)
.venv/bin/python -m pytest --cov=pyoctopus
```

Tests marked `vm` run real administrative commands and are skipped unless both conditions hold:

```bash
PYOCTOPUS_VM_TESTS=1 PYOCTOPUS_VM_HOSTNAMES=<vm-hostname> .venv/bin/python -m pytest -m vm
```

Run them only inside the isolated evaluation VM, from a snapshot, after `sudo -v`. The full procedure is in `docs/vm-verification-stage3.md`.

## Layout

```
src/pyoctopus/
  cli.py, app.py, context.py, config.py
  core/      runner (only subprocess caller), privilege, validators, preflight, errors, results
  db/        connection, migrations (PRAGMA user_version), repositories for the six tables
  services/  business logic, no UI imports (audit service so far)
  ui/        Textual screens, dialogs, stylesheet
tests/       unit, db, ui, integration (vm)
docs/        design decisions and reference-project notes
```

See `docs/design-decisions.md` for the reasoning behind each design choice.
