# Windows Maintenance Mode (`Kiosk_Maintenance`)

Secure, least-privilege **Maintenance Mode (v1.0)** for **Windows 10 Enterprise** kiosk devices running a custom Winlogon shell in place of `Explorer.exe`.

Authorized technicians press **`Ctrl + Alt + M`** inside the kiosk session, authenticate with dedicated maintenance credentials (independent of Windows accounts), and perform controlled diagnostics and administrative tasks without exposing a Windows desktop, elevating the UI, or modifying Winlogon / `Ctrl+Alt+Del` (SAS) / Credential Providers.

---

## Core Architectural Principle

> **Separation of UI, Authentication, Privilege Management, and Command Execution.**

| Executable | Context & Privilege | Responsibility |
|---|---|---|
| `KioskMaintenanceLauncher.exe` (`launcher/main.py`) | Kiosk user session (**unprivileged**, no GUI toolkit) | Registers global hotkey `Ctrl+Alt+M` via `RegisterHotKey` (`MOD_NOREPEAT`), enforces single instance via `Local\` mutex, launches or activates the UI, and keeps working after the UI exits. |
| `KioskMaintenanceUI.exe` (`ui/app.py`) | Kiosk user session (**unprivileged**, PySide6 dark fullscreen) | Renders Login screen and 8-section Maintenance Dashboard; derives Argon2id keys client-side and wipes secrets immediately; never executes administrative operations directly. |
| `KioskMaintenanceService.exe` (`service/service.py`) | Session 0 Windows Service (`LocalSystem`) | Owns `credentials.json`, challenge-response authentication, brute-force lockout, connection-bound sessions, step-up elevation, allow-listed actions, a separately gated administrator console, and tamper-evident audit logging over a restricted Named Pipe. |
| `KioskMaintenanceAdmin.exe` (`tools/admin_cli.py`) | Elevated administrator CLI (local / WinRM / SSH) | Provisions credentials (`user add/password/role/disable/remove`), initialises/validates `config.json`, verifies the cryptographic audit chain (`audit verify`), and runs installation health checks (`doctor`). |

### Explicit Non-Goals (Never Modified)
- Does **not** replace or intercept Windows Secure Attention Sequence (`Ctrl+Alt+Del`) or Secure Desktop.
- Does **not** implement or register a Windows Credential Provider or touch system DLLs.
- Does **not** modify `HKLM\...\Winlogon\Shell` or depend on `Explorer.exe`.
- Never exposes an unauthenticated shell. The optional free-form console requires an **admin** session and fresh password confirmation; operators/viewers use the allow-listed shortcuts only.

---

## Security Highlights

1. **Zero-Password IPC (Argon2id + HMAC-SHA256 Challenge-Response)**
   - Authentication passwords are never stored in `config.json`, never written to logs, and **never sent over the Named Pipe**. Do not put secrets in console commands: command text and output excerpts are audited.
   - `auth.challenge` returns a single-use `challenge_id` (60 s TTL), a 32-byte server nonce, the user's salt (or a deterministic HMAC-derived salt for unknown users to prevent account enumeration), and Argon2id parameters (`m=64 MiB, t=3, p=4`).
   - The client derives `K = Argon2id(password, salt, params)` and sends `HMAC-SHA256(K, "KioskMaintenance-auth-v1" | username | server_nonce | client_nonce)`. Failed attempts trigger exponential lockout (`300 s` doubling up to `3600 s`).
2. **Hardened Named Pipe IPC (`\\.\pipe\KioskMaintenance`)**
   - Protected DACL granting `SYSTEM` + `Administrators` full control and explicitly configured `allowed_accounts` read/write (`PIPE_REJECT_REMOTE_CLIENTS` enabled).
   - Client verifies the pipe server PID runs as `LocalSystem` before transmitting any frame.
   - Framed JSON v1 (`1 MiB` max frame) with strictly monotonic per-connection `seq`, unique request `id` replay cache, and rate limiting.
3. **Session & Step-Up Privilege Control**
   - Sessions keep only `SHA-256(token)` in memory, bind strictly to `connection_id` (immediately revoked if the pipe disconnects or the UI crashes), and enforce idle (`600 s`) and lifetime (`8 h`) timeouts.
   - Roles (`viewer`, `operator`, `admin`) and action tiers (`read`, `standard`, `privileged`). Privileged catalog operations require `admin`, a fresh step-up password re-verification (`auth.elevate`, `300 s` window), and confirmation where specified (`confirm=True`). The free-form console also requires `admin` and fresh step-up elevation; pressing Enter/Run submits the typed command without an additional per-command dialog.
4. **Allow-Listed Execution & Process/Kiosk Safety**
   - 42 built-in actions across 8 dashboard categories (`System Information`, `Network Diagnostics`, `Service Management`, `Process Management`, `Disk Information`, `Event Logs`, `Command Console`, `Power Management`).
   - `cmd` templates execute fixed `System32` `.exe` argument vectors without `cmd.exe /c`; `powershell` templates execute constant scripts receiving validated parameters solely via `$env:MM_PARAM_*` environment variables.
   - The catalog process-termination action refuses system processes (`lsass.exe`, `winlogon.exe`, `csrss.exe`, PID ≤ 4), Maintenance Mode binaries, and the configured Winlogon kiosk shell executable.
   - The administrator console intentionally permits commands outside the allow-list, with service-account privileges (**LocalSystem** in production). Catalog safety restrictions do **not** constrain free-form commands. Set `command.enable_interactive_console` to `false` and restart the service to retain allow-list-only operation.
5. **Tamper-Evident Audit Trail**
   - Append-only SHA-256 hash-chained JSONL (`%ProgramData%\KioskMaintenance\logs\audit.log`) with size rotation, automatic secret redaction, and Windows Event Log mirroring (`Application` source `KioskMaintenance`, Event IDs `1000–1301`).

---

## Command Console and Exit

The **Command Console** tab contains a resizable side-by-side layout:

- **Left:** direct PowerShell command entry (default), optional CMD selector, directory prompt, stdout/stderr, status and elapsed time. Enter executes; Up/Down recall history; Esc clears the input line; `cls`, `clear` or `Clear-Host` clear the display.
- **Right:** all console shortcuts, a text filter and parameter fields. Double-click or **Run in Terminal** executes the allow-listed action; **Insert to Prompt** copies a built-in command into the matching shell for editing, using the selected parameters. Custom catalog extensions remain runnable even when no insertion snippet is available.
- Free-form commands require an `admin` account and fresh elevation. Operators/viewers retain their permitted shortcuts. The service enforces authorization independently of the UI. Commands, results and access denials are audited.
- The service controls timeouts (normally 60 seconds, capped by `command.max_timeout_seconds`), bounded output capture and concurrency. Oversized output is marked as truncated, not allowed to exhaust memory or break the IPC frame.

**Shell scope:** this is a command-at-a-time console, not a persistent PTY. Each submission starts a fresh process; filesystem working directories are returned and reused (`Set-Location`/`cd` in PowerShell; standalone `cd`, `chdir`, `cd /d` and drive switches in CMD). Variables, functions and environment changes do not survive between submissions. Output is displayed when a command completes. Interactive prompts (`Read-Host`, password prompts), interactive SSH sessions and full-screen console programs are not supported. On non-Windows development hosts PowerShell requires `pwsh`; PowerShell input is never silently executed as `/bin/sh`.

**Exit is different from Logout:**

- **Exit** in the dashboard, **Exit (Esc)** at Login, Alt+F4, or top-level `exit` in the command input closes all Maintenance UI windows immediately. `exit` remains usable while a command is running.
- Logout is attempted for at most 500 ms on Exit; the connection is then closed and credentials wiped without waiting for a blocked request. The service detects the disconnect and revokes the session, cancelling an active console process. Late login/status results cannot reopen a window. Background UI workers do not keep Python alive after the Qt event loop ends.
- **Logout** returns to the Login page instead. The kiosk application, Windows service and hotkey launcher are intentionally **not** stopped by Exit: `Ctrl+Alt+M` can reopen Maintenance Mode later.

### Changing the global shortcut

The launcher reads `launcher.hotkey` once at startup. The default remains
`Ctrl+Alt+M`; `Ctrl+Alt+Backspace` is also supported (`VK_BACK`, `0x08`, **not**
Delete). Change only the `hotkey` property in the configuration passed to the
launcher with `--config`, preserving `ui_command` and all other settings. With
the separate kiosk client configuration, this is normally
`C:\Program Files\KioskMaintenance\client.config.json`. For the development
setup it can instead be `.dev_data\hotkey\config.json`. Editing
`packaging/config.example.json` alone does not change an installed launcher.

For an existing client configuration, use `setshortcut.ps1` from the release
bundle (or `packaging/setshortcut.ps1` in a source checkout). Run in an elevated
PowerShell on the kiosk VM when the configuration is under Program Files:

```powershell
& "C:\Program Files\KioskMaintenance\setshortcut.ps1" `
    -ConfigPath "C:\Program Files\KioskMaintenance\client.config.json" `
    -Hotkey "Ctrl+Alt+Backspace"

# Verify the task uses that same configuration, then restart it while the
# kiosk user is logged in. The helper does not change the task or service.
(Get-ScheduledTask -TaskName "KioskMaintenanceLauncher").Actions |
    Format-List Execute, Arguments
Stop-ScheduledTask -TaskName "KioskMaintenanceLauncher"
Start-ScheduledTask -TaskName "KioskMaintenanceLauncher"
```

The helper adds a missing `launcher` object or `hotkey` property, preserves
existing settings (including `ui_command`), writes UTF-8 without a BOM and saves
a timestamped `.bak-...` copy of the original via atomic file replacement.
Malformed JSON and non-object `launcher` sections are rejected without changing
the file. Use `-WhatIf` to preview without writing. The configuration must already
exist; choose the actual path used by the launcher rather than an example file.

**PowerShell `PropertyNotFound` on `hotkey`:** the previous direct assignment
`$config.launcher.hotkey = ...` assumed the field already existed. Objects from
`ConvertFrom-Json` require `Add-Member` to add an absent property. Use the helper
above instead; this script fix itself does not require rebuilding the EXEs.

An older packaged launcher that does not recognize `Backspace` must first be
rebuilt from updated source and redeployed as part of the release bundle; a
configuration change cannot add the key to an old EXE. If you rerun `install.ps1`,
reapply any custom task `--config` argument, because the installer recreates its
action. A manually started launcher must be stopped and restarted with the same
`--config` argument instead of restarting the task. Neither a service restart
nor a Winlogon/`applyAPP.ps1` change is needed solely for changing the shortcut.

In the kiosk user's `%LOCALAPPDATA%\KioskMaintenance\logs\launcher.log`, look for
`hotkey Ctrl+Alt+BACKSPACE registered`. An `already registered` error indicates
another application owns the combination. Test with keyboard focus inside the
VM so the virtualization host does not intercept it. Actual global-hotkey
registration must be verified on Windows; automated tests check configuration,
virtual-key mapping and the registration call using Win32 test doubles.

### Existing PowerShell kiosk shell (`applyAPP.ps1`)

`packaging/applyAPP.ps1` is a standalone replacement for the user's watchdog;
release bundles also include it. Its defaults match the existing deployment:

- Kiosk: `C:\vkiosk.exe` (process `vkiosk`).
- Fullscreen helper: `C:\Avid\fullscreen.exe`, receiving the argument `vkiosk`.
- Maintenance detector: packaged `KioskMaintenanceUI.exe` in the **same Windows
  session**, including both Login and Dashboard. Python development UIs are not
  detected. Process presence is coordination only, not an authentication check.

The script normally starts the kiosk first, then the helper if missing. While
the Maintenance UI exists, it leaves the kiosk alive, defers kiosk/helper
restarts, and stops only a helper whose **session and executable path** match.
It never kills the kiosk, PowerShell shell, maintenance launcher or service.
After Exit or a UI crash, supervision resumes on subsequent polling cycles.
If the kiosk itself exits during Maintenance, it is restarted only after the
UI closes. Default polling is 1 second, with a 5-second cooldown for child
launch/stop retries to avoid rapid crash loops. The maintenance Scheduled Task
still owns the launcher/hotkey; the watchdog never auto-starts the UI or changes
`Ctrl+Alt+Backspace`/any configured shortcut.

**External-helper caveat:** stopping `fullscreen.exe` must be confirmed safe on
a test VM. It may not undo an existing TopMost flag or other window changes.
Use `-KeepFullscreenDuringMaintenance` to leave an existing helper running
(restarts remain deferred); in that mode the helper must cooperate on its own.
Reliable window-focus/TopMost coordination may require changing the helper's
source. No source or binary for this helper is shipped with this project.

Deployment on the kiosk VM, without changing Winlogon or `RestrictRun`:

1. Back up `C:\Avid\applyAPP.ps1` with a distinct timestamped name.
2. Copy the new script to **that same path** with administrator privileges.
   Installing Maintenance alone does not overwrite the external kiosk script.
   Keep the script/executables writable only by trusted administrators.
3. Sign out of the kiosk account and sign back in (or restart the test VM).
   An already-running PowerShell loop does not reload a changed file. Do not
   launch this alongside the original loop; the new per-session mutex prevents
   duplicate *new* copies but cannot coordinate the original script.
4. Verify normal kiosk startup; open Maintenance with the configured shortcut;
   check that input focus is usable and `vkiosk` is still running; press Exit
   and verify normal fullscreen-helper operation resumes. Test in a VM with an
   independent administrator recovery path before deploying to a live kiosk.

The existing Shell command can remain
`PowerShell.exe -WindowStyle hidden -File C:\Avid\applyAPP.ps1`.
Run the watchdog as the kiosk user, not as an elevated process or Session 0
service. Optional parameters are `-AppPath`, `-FullscreenExe`, `-PollSeconds`,
`-RestartDelaySeconds` and `-KeepFullscreenDuringMaintenance`. These do not
alter service permissions or require exposing an administrator console to the
kiosk account.

Diagnostic messages go to the kiosk user's
`%LOCALAPPDATA%\KioskMaintenance\logs\watchdog.log`. Repeated errors are throttled;
one 1 MiB log plus one rotated backup is retained. A missing helper or a logging
failure does not stop the supervision loop. PowerShell regression scenarios use
process doubles and must be run where Windows PowerShell 5.1 or `pwsh` is
available; actual helper/foreground behavior needs a Windows VM smoke test.

---

## Repository Structure

```text
├── core/               # Config schema, protocol framing, models, error codes, Win32 ACL/pipe helpers
├── authentication/     # Argon2id credential store & challenge-response AuthManager
├── audit/              # SHA-256 hash-chained JSONL audit logger + Windows Event Log mirror
├── service/            # Windows Service, NamedPipeServer, SessionManager, Catalog, CommandManager
│   └── operations/     # Native & template handlers (system, network, services, processes, disks, logs, power)
├── client/             # Named pipe / loopback transport & IpcClient
├── launcher/           # Global hotkey daemon (Ctrl+Alt+M) & single-instance UI launcher
├── ui/                 # PySide6 fullscreen LoginWindow, 8-panel DashboardWindow & dark theme
│   └── components/     # Reusable tables, parameter forms, elevation dialog & section panels
├── tools/              # Administrative CLI (admin_cli.py) & loopback dev server (dev_service.py)
├── packaging/          # PyInstaller spec, build.ps1, install.ps1, uninstall.ps1, recovery.ps1, examples
└── tests/              # End-to-end IPC, auth/lockout, audit chain, session, catalog, CLI & offscreen UI tests
```

---

## Development & Testing

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt

# Lint & formatting checks
.venv/bin/python -m ruff format --check .
.venv/bin/python -m ruff check .

# Run full automated test suite (includes isolated UI-process Exit regressions)
.venv/bin/python -m pytest -v
```

To exercise the UI against a local loopback service on a development workstation:

```bash
# Terminal 1: start loopback development service and bootstrap an admin user
.venv/bin/python -m tools.dev_service --create-admin admin

# Terminal 2: launch UI connected to the loopback development service
.venv/bin/python -m ui.app --connect 127.0.0.1:8765
```

The Windows-only smoke test exercises real PowerShell UTF-8 output, directory changes, failures/native exit codes, and CMD executable paths containing spaces. It is skipped on Linux; run the test suite on Windows before deploying a release.

---

## Production Packaging & Deployment (Windows 10 Enterprise)

### 1. Build Release Bundle (Python 3.12 on Windows)

```powershell
pip install -r requirements-build.txt
.\packaging\build.ps1
```

Produces self-contained `dist\KioskMaintenance\` containing `KioskMaintenanceService.exe`, `KioskMaintenanceLauncher.exe`, `KioskMaintenanceUI.exe`, `KioskMaintenanceAdmin.exe`, and deployment scripts.

### 2. Install on Kiosk Target (Elevated PowerShell)

```powershell
.\install.ps1 -KioskAccount ".\KioskUser" -BootstrapAdmin "admin"
```

`install.ps1`:
- Installs binaries into `C:\Program Files\KioskMaintenance` with locked ACLs (`SYSTEM` + `Administrators` full, `Users` read/execute).
- Initialises `C:\ProgramData\KioskMaintenance` (`SYSTEM` + `Administrators` only) and grants `.\KioskUser` Named Pipe access in `config.json`.
- Installs and starts the `KioskMaintenance` Windows Service with automatic crash-restart recovery (`sc.exe failure`).
- Registers a `Limited` (non-elevated) `AtLogOn` Scheduled Task `KioskMaintenanceLauncher` for `.\KioskUser` — **works reliably without `Explorer.exe`** when a custom Winlogon shell is active.

### 3. Ongoing Credential, Config & Audit Operations

```powershell
KioskMaintenanceAdmin.exe user list
KioskMaintenanceAdmin.exe user add tech01 --role operator
KioskMaintenanceAdmin.exe user password admin
KioskMaintenanceAdmin.exe audit verify
KioskMaintenanceAdmin.exe doctor
```

### 4. Break-Glass Recovery & Uninstallation

Operable out-of-band (WinRM, SSH, fleet agent, or local admin console) without touching the kiosk shell:

```powershell
.\recovery.ps1 -Action Status
.\recovery.ps1 -Action ResetLockout
.\recovery.ps1 -Action ResetAdminPassword -Username admin
.\recovery.ps1 -Action DisableMaintenance

# Clean uninstall (preserves C:\ProgramData\KioskMaintenance audit logs unless -PurgeData is passed)
.\uninstall.ps1
```
