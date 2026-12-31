"""Authenticated Windows Named Pipe IPC server for NazarGuardService.

Uses Windows token impersonation (ImpersonateNamedPipeClient + CheckTokenMembership)
to verify the caller's real Windows SID and Administrator group membership.
"""

from __future__ import annotations

import json
import logging
import struct
import threading
from typing import Callable, Optional

from .ipc_auth import CallerIdentity, ServicePaths, dispatch_request

PIPE_NAME = r"\\.\pipe\NazarGuardIPC"
MAX_MSG_BYTES = 128 * 1024


def _read_frame(pipe_handle) -> Optional[dict]:
    import win32file

    _, raw_len = win32file.ReadFile(pipe_handle, 4)
    if len(raw_len) < 4:
        return None
    msg_len = struct.unpack("<I", raw_len)[0]
    if msg_len == 0 or msg_len > MAX_MSG_BYTES:
        return None
    chunks = []
    remaining = msg_len
    while remaining > 0:
        _, part = win32file.ReadFile(pipe_handle, remaining)
        if not part:
            return None
        chunks.append(part)
        remaining -= len(part)
    data = json.loads(b"".join(chunks).decode("utf-8"))
    return data if isinstance(data, dict) else None


def _write_frame(pipe_handle, payload: dict) -> None:
    import win32file

    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    win32file.WriteFile(pipe_handle, struct.pack("<I", len(encoded)) + encoded)
    win32file.FlushFileBuffers(pipe_handle)


def _impersonate_named_pipe_client(pipe_handle) -> None:
    """Impersonate a connected Named Pipe client across pywin32 versions."""
    import win32pipe
    import win32security

    fn = getattr(win32pipe, "ImpersonateNamedPipeClient", None)
    if fn is not None:
        fn(pipe_handle)
        return

    fn = getattr(win32security, "ImpersonateNamedPipeClient", None)
    if fn is not None:
        fn(pipe_handle)
        return

    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
    advapi32.ImpersonateNamedPipeClient.restype = wintypes.BOOL
    raw_handle = int(pipe_handle)
    if not advapi32.ImpersonateNamedPipeClient(raw_handle):
        err = ctypes.get_last_error()
        raise ctypes.WinError(err)


def _get_caller_identity(pipe_handle) -> CallerIdentity:
    """Impersonate connected client to obtain OS-verified SID, username, and Admin status."""
    import win32api
    import win32con
    import win32security

    _impersonate_named_pipe_client(pipe_handle)
    try:
        token = win32security.OpenThreadToken(
            win32api.GetCurrentThread(),
            win32con.TOKEN_QUERY,
            True,
        )
        try:
            user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
            sid_str = win32security.ConvertSidToStringSid(user_sid)
            try:
                name, domain, _ = win32security.LookupAccountSid(None, user_sid)
                username = f"{domain}\\{name}" if domain else name
            except Exception:
                username = sid_str

            admins_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None)
            is_admin = bool(win32security.CheckTokenMembership(token, admins_sid))
            return CallerIdentity(is_admin=is_admin, sid=sid_str, username=username)
        finally:
            win32api.CloseHandle(token)
    finally:
        win32security.RevertToSelf()


class NazarGuardIPCServer:
    def __init__(
        self,
        paths: ServicePaths,
        logger: logging.Logger,
        on_change: Optional[Callable[[bool], None]] = None,
    ) -> None:
        self.paths = paths
        self.logger = logger
        self.on_change = on_change
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._dispatch_lock = threading.Lock()

    def start(self) -> None:
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, name="NazarGuardIPC", daemon=True)
        self._thread.start()
        self.logger.info("Authenticated IPC server listening on %s", PIPE_NAME)

    def stop(self) -> None:
        self._stop_event.set()
        # Wake ConnectNamedPipe by briefly connecting as a dummy client.
        try:
            import win32file

            handle = win32file.CreateFile(
                PIPE_NAME,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
            win32file.CloseHandle(handle)
        except Exception:
            pass
        if self._thread:
            self._thread.join(timeout=5)

    def _create_pipe(self):
        import win32pipe
        import win32security

        # Allow LocalSystem, Administrators, and Interactive/Builtin Users to connect.
        # Reject remote network clients with PIPE_REJECT_REMOTE_CLIENTS.
        sddl = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;BU)"
        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            sddl, win32security.SDDL_REVISION_1
        )
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = sd
        sa.bInheritHandle = False

        pipe_mode = (
            win32pipe.PIPE_TYPE_BYTE
            | win32pipe.PIPE_READMODE_BYTE
            | win32pipe.PIPE_WAIT
            | getattr(win32pipe, "PIPE_REJECT_REMOTE_CLIENTS", 0x00000008)
        )
        return win32pipe.CreateNamedPipe(
            PIPE_NAME,
            win32pipe.PIPE_ACCESS_DUPLEX,
            pipe_mode,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            MAX_MSG_BYTES,
            MAX_MSG_BYTES,
            5000,
            sa,
        )

    def _handle_client(self, pipe_handle) -> None:
        import win32api
        import win32pipe

        try:
            request = _read_frame(pipe_handle)
            if request is None:
                _write_frame(pipe_handle, {"ok": False, "code": 400, "error": "Invalid IPC request."})
                return

            caller = _get_caller_identity(pipe_handle)
            with self._dispatch_lock:
                response = dispatch_request(
                    request,
                    caller,
                    self.paths,
                    self.logger,
                    on_change=self.on_change,
                )
            _write_frame(pipe_handle, response)
        except Exception as exc:
            if not self._stop_event.is_set():
                self.logger.warning("IPC client handling error: %s", exc)
        finally:
            try:
                win32pipe.DisconnectNamedPipe(pipe_handle)
            except Exception:
                pass
            try:
                win32api.CloseHandle(pipe_handle)
            except Exception:
                pass

    def _serve_loop(self) -> None:
        import win32api
        import win32pipe

        # Pre-create the first listening instance so the pipe name stays alive across accepts.
        next_pipe = None
        while not self._stop_event.is_set():
            pipe_handle = None
            try:
                pipe_handle = next_pipe if next_pipe is not None else self._create_pipe()
                next_pipe = None
                try:
                    win32pipe.ConnectNamedPipe(pipe_handle, None)
                except Exception as conn_exc:
                    err_code = getattr(conn_exc, "winerror", None)
                    if err_code is None and conn_exc.args and isinstance(conn_exc.args[0], int):
                        err_code = conn_exc.args[0]
                    # ERROR_PIPE_CONNECTED (535) means a client connected between
                    # CreateNamedPipe and ConnectNamedPipe — that is a valid connection.
                    if err_code != 535:
                        raise
                if self._stop_event.is_set():
                    try:
                        win32pipe.DisconnectNamedPipe(pipe_handle)
                    except Exception:
                        pass
                    try:
                        win32api.CloseHandle(pipe_handle)
                    except Exception:
                        pass
                    break

                # Immediately allocate the next instance before dispatching the worker thread
                # so Windows never reports ERROR_FILE_NOT_FOUND between rapid back-to-back requests.
                try:
                    next_pipe = self._create_pipe()
                except Exception as exc:
                    next_pipe = None
                    self.logger.warning("Failed pre-creating next IPC pipe instance: %s", exc)

                worker = threading.Thread(
                    target=self._handle_client,
                    args=(pipe_handle,),
                    name="NazarGuardIPC-Worker",
                    daemon=True,
                )
                pipe_handle = None  # Ownership transferred to worker thread.
                worker.start()
            except Exception as exc:
                if not self._stop_event.is_set():
                    self.logger.warning("IPC accept loop error: %s", exc)
                if pipe_handle is not None:
                    try:
                        win32api.CloseHandle(pipe_handle)
                    except Exception:
                        pass

        if next_pipe is not None:
            try:
                win32api.CloseHandle(next_pipe)
            except Exception:
                pass
