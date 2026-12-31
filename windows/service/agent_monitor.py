"""Starts the title agent in each active user session and restarts it if it dies or freezes."""

from __future__ import annotations

import logging
import subprocess
import sys
import threading
import time
from pathlib import Path

import win32con
import win32event
import win32job
import win32process
import win32profile
import win32security
import win32ts

CHECK_SECONDS = 2
STALE_SECONDS = 10
STARTUP_SECONDS = 45
# SYSTEM: full control. Users: may only signal the heartbeat (EVENT_MODIFY_STATE).
BEAT_SDDL = "D:(A;;GA;;;SY)(A;;0x0002;;;BU)"


def agent_command(beat_name: str) -> list:
    if getattr(sys, "frozen", False):
        return [str(Path(sys.executable).with_name("NazarGuardAgent.exe")), "--beat", beat_name]
    script = Path(__file__).resolve().parent.parent / "agent" / "title_agent.py"
    return [str(Path(sys.exec_prefix) / "pythonw.exe"), str(script), "--beat", beat_name]


class AgentMonitor:
    def __init__(self, logger: logging.Logger):
        self.logger = logger
        self.agents: dict = {}  # session id -> state
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="agent-monitor", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._check()
            except Exception as exc:
                self.logger.warning("Agent monitor error: %s", exc)
            self._stop.wait(CHECK_SECONDS)
        for sid in list(self.agents):
            self._kill(sid)

    def _check(self) -> None:
        sessions = {s["SessionId"]: s["State"] for s in win32ts.WTSEnumerateSessions()}
        now = time.monotonic()
        for sid, agent in list(self.agents.items()):
            if win32event.WaitForSingleObject(agent["beat"], 0) == win32event.WAIT_OBJECT_0:
                agent["deadline"] = now + STALE_SECONDS
            exited = win32event.WaitForSingleObject(agent["process"], 0) == win32event.WAIT_OBJECT_0
            if sid not in sessions or exited or now > agent["deadline"]:
                self._kill(sid)
        for sid, state in sessions.items():
            if sid != 0 and state == win32ts.WTSActive and sid not in self.agents:
                try:
                    self._start(sid)
                except Exception as exc:  # e.g. nobody signed in to this session yet
                    self.logger.debug("Could not start agent in session %s: %s", sid, exc)

    def _start(self, sid: int) -> None:
        token = win32ts.WTSQueryUserToken(sid)
        beat_name = f"Global\\NazarGuardBeat-{sid}"
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = (
            win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(BEAT_SDDL, 1))
        beat = win32event.CreateEvent(attributes, False, False, beat_name)

        # The job ends the whole agent process tree (a one-file EXE has two processes),
        # also if the service itself exits.
        job = win32job.CreateJobObject(None, "")
        info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
        info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)

        startup = win32process.STARTUPINFO()
        startup.lpDesktop = r"winsta0\default"
        command = agent_command(beat_name)
        process, thread, _, _ = win32process.CreateProcessAsUser(
            token, command[0], subprocess.list2cmdline(command), None, None, False,
            win32con.CREATE_SUSPENDED | win32con.CREATE_NO_WINDOW | win32con.CREATE_UNICODE_ENVIRONMENT,
            win32profile.CreateEnvironmentBlock(token, False), None, startup)
        try:
            win32job.AssignProcessToJobObject(job, process)
            win32process.ResumeThread(thread)
        except Exception:
            win32process.TerminateProcess(process, 1)
            raise
        self.agents[sid] = {
            "process": process, "job": job, "beat": beat,
            "deadline": time.monotonic() + STARTUP_SECONDS,
        }
        self.logger.info("Title agent started in session %s.", sid)

    def _kill(self, sid: int) -> None:
        agent = self.agents.pop(sid)
        try:
            win32job.TerminateJobObject(agent["job"], 1)
        except Exception as exc:
            self.logger.warning("Could not stop agent in session %s: %s", sid, exc)
        for key in ("process", "job", "beat"):
            agent[key].Close()
