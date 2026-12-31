# Nazar Guard — Windows 11 Pro Protection System (v1.2.0)

Administrator-managed Windows Service with **server-side RBAC**, **authenticated Named Pipe IPC**, an **add-only desktop GUI** for Standard Users, full control for Administrators, and an optional Microsoft Edge extension.

> **Important Security Boundary:** The optional Microsoft Edge extension may still be removable or disabled by a Standard User unless a supported browser force-install policy (`force_install_extension_id` from Microsoft Edge Add-ons Store or AD/MDM) is configured. If the extension is removed, **`NazarGuardService` continues performing all OS-level protections independently.**

## Role-Based Access Control (Enforced by `NazarGuardService`)

Authorization is checked **inside the Windows Service** on every request via `ImpersonateNamedPipeClient` + `CheckTokenMembership` (`WinBuiltinAdministratorsSid`). Client-supplied `is_admin` / `role` JSON fields are ignored, and all denied requests are logged with `[AUDIT-DENY]` in `C:\ProgramData\NazarGuard\logs\service.log`.

| Action | Standard User | Administrator | Enforcement Layer |
| --- | --- | --- | --- |
| Open Desktop GUI (`Nazar Guard` Start Menu app) | Allowed | Allowed | Public Start Menu shortcut (`nazar_guard_app.py`) |
| View protection status & blocked lists (`get_status`, `list_entries`) | Allowed | Allowed | Named Pipe IPC (`\\.\pipe\NazarGuardIPC`) |
| Add blocked websites (`add_domain`) | **Allowed (add-only)** | Allowed | Named Pipe IPC + instant reconciliation |
| Add blocked keywords (`add_keyword`) | **Allowed (add-only)** | Allowed | Named Pipe IPC + instant reconciliation |
| Remove websites / keywords (`remove_domain`, `remove_keyword`) | **Denied (403)** | Allowed | Service RBAC + NTFS ACL on `ProgramData\config` |
| Add/remove allowlist (`allow_domain`, `remove_allow_domain`) | **Denied (403)** | Allowed | Service RBAC |
| Enable / disable protection (`set_protection_enabled`) | **Denied (403)** | Allowed | Service RBAC |
| Force remote filter download (`force_update`) | **Denied (403)** | Allowed | Service RBAC |
| Stop / disable / delete `NazarGuardService` | **Denied** | Allowed | Windows SCM Service DACL (`BU` read/query only) |
| Modify `config\`, `cache\`, `logs\`, or `Program Files` | **Denied** | Allowed | NTFS ACLs |
| Uninstall application | **Denied** | Allowed | Elevated `scripts/uninstall.ps1` |

## New Files in v1.2.0
- `service/ipc_auth.py` — Pure-Python RBAC policy table & request dispatcher (`CallerIdentity`, `STANDARD_USER_ACTIONS`, `ADMIN_ONLY_ACTIONS`).
- `service/ipc_server.py` — Windows Named Pipe server (`\\.\pipe\NazarGuardIPC`) with `PIPE_REJECT_REMOTE_CLIENTS` and real Windows token impersonation.
- `service/ipc_client.py` — Length-prefixed JSON IPC client helper.
- `nazar_guard_app.py` — Desktop GUI (`tkinter`) showing verified role, live status, add-only controls for Standard Users, and full admin controls for Administrators.
- `tests/test_ipc_auth.py` — Unit tests verifying add-only Standard User access, spoof-flag rejection (`403`), and full Administrator control.

## Quick Setup (Windows 11 Pro, Administrator PowerShell)
```powershell
# Core service + Start Menu GUI + system DNS
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -SetSystemDns

# With optional Edge extension files
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -SetSystemDns -InstallExtension

# Register read-only Native Messaging sync after loading unpacked extension
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -InstallExtension -ExtensionId "YOUR_32_CHAR_ID"
```

## Verify
Run as **Administrator**, then again from the **Standard User** account:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\verify-security.ps1
```

## Clean Uninstall (Administrator Only)
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1 -RemoveData -ResetDns
```
