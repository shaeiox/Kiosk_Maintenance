"""Windows service entry point (FR-06).

The service runs as LocalSystem (or a dedicated service account) in session 0
and is completely independent from the launcher and the UI. It owns the
credential store, the authentication backend, the session manager, the
allow-listed command execution and the audit log.

Usage (source checkout)::

    python -m service.service install
    python -m service.service start | stop | remove
    python -m service.service debug      # run in the foreground

Usage (packaged)::

    KioskMaintenanceService.exe install
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.exceptions import UnsupportedPlatformError
from core.version import SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME
from service.host import ServiceHost

try:  # pragma: no cover - Windows only
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    _ServiceFramework: Any = win32serviceutil.ServiceFramework
except ImportError:  # pragma: no cover - imported for tests on other platforms
    servicemanager = None
    win32event = None
    win32service = None
    win32serviceutil = None
    _ServiceFramework = object


class MaintenanceService(_ServiceFramework):  # type: ignore[misc, valid-type]
    """The Kiosk Maintenance service."""

    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    def __init__(self, args: list[str]) -> None:
        super().__init__(args)
        self._stop_event = win32event.CreateEvent(None, 0, 0, None)
        self._host: ServiceHost | None = None

    def GetAcceptedControls(self) -> int:
        return win32service.SERVICE_ACCEPT_STOP | win32service.SERVICE_ACCEPT_SHUTDOWN

    def SvcDoRun(self) -> None:  # pragma: no cover - exercised by the SCM
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            0xF000,
            (f"{SERVICE_DISPLAY_NAME} is starting.",),
        )
        try:
            self._host = ServiceHost.from_config_file()
            self._host.start()
        except Exception as exc:  # noqa: BLE001 - report and stop cleanly
            servicemanager.LogErrorMsg(f"{SERVICE_DISPLAY_NAME} failed to start: {exc}")
            self.SvcStop()
            return
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            0xF001,
            (f"{SERVICE_DISPLAY_NAME} is running.",),
        )
        win32event.WaitForSingleObject(self._stop_event, win32event.INFINITE)
        self._shutdown()

    def SvcStop(self) -> None:  # pragma: no cover - exercised by the SCM
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self._stop_event)

    def _shutdown(self) -> None:  # pragma: no cover - exercised by the SCM
        if self._host is not None:
            try:
                self._host.stop()
            except Exception as exc:  # noqa: BLE001
                servicemanager.LogErrorMsg(f"{SERVICE_DISPLAY_NAME} failed to stop cleanly: {exc}")
            self._host = None
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            0xF002,
            (f"{SERVICE_DISPLAY_NAME} has stopped.",),
        )


def main() -> int:
    if win32serviceutil is None:
        raise UnsupportedPlatformError("the Windows service can only run on Windows")
    if len(sys.argv) == 1:
        # Started by the Service Control Manager.
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(MaintenanceService)
        servicemanager.StartServiceCtrlDispatcher()
        return 0
    win32serviceutil.HandleCommandLine(MaintenanceService)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
