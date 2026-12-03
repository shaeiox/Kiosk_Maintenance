"""Hotkey daemon for the kiosk user session.

This process is started at logon (scheduled task or Run key) and stays almost
idle: it registers ``Ctrl+Alt+M`` and, when the shortcut is pressed, starts or
activates the maintenance UI. It never imports PySide6, so its memory footprint
stays small and a crash of the UI cannot take the hotkey down with it.

Run it with::

    python -m launcher.main [--config PATH] [--log-level LEVEL]
"""

from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

if __package__ in (None, ""):  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import paths
from core.config import load_config
from core.exceptions import ConfigError, MaintenanceError
from core.logging_setup import configure_file_logging, parse_level
from core.version import LAUNCHER_MUTEX, VERSION
from core.win32_utils import create_single_instance_mutex, is_windows
from launcher.hotkey import HotkeyError, HotkeyListener, HotkeySpec
from launcher.ui_process import UiProcessManager


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kiosk-maintenance-launcher", description=__doc__)
    parser.add_argument("--config", type=Path, default=None, help="path to config.json")
    parser.add_argument("--log-level", default="INFO", help="DEBUG, INFO, WARNING or ERROR")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_file_logging(
        "kiosk_maintenance.launcher",
        paths.user_log_dir() / "launcher.log",
        level=parse_level(args.log_level),
    )
    if not is_windows():
        logger.error("the launcher only runs on Windows")
        return 2
    try:
        config = load_config(args.config)
        spec = HotkeySpec.parse(config.launcher.hotkey)
    except (ConfigError, HotkeyError) as exc:
        logger.error("invalid configuration: %s", exc)
        return 2

    mutex = create_single_instance_mutex(LAUNCHER_MUTEX)
    if mutex is None:
        logger.info("another launcher instance is already running; exiting")
        return 0

    stop_event = threading.Event()

    def _stop(_signum: int, _frame: object) -> None:
        logger.info("stop requested")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _stop)
        except (ValueError, OSError):  # pragma: no cover - not available in every context
            pass

    ui = UiProcessManager(config.launcher.ui_command, logger)
    listener = HotkeyListener(
        spec,
        ui.activate_or_launch,
        retry_interval=float(config.launcher.retry_interval_seconds),
        logger=logger,
    )
    logger.info("launcher %s started (hotkey %s)", VERSION, spec)
    try:
        listener.run(stop_event)
    except MaintenanceError as exc:
        logger.error("the launcher stopped: %s", exc)
        return 1
    except Exception:
        logger.exception("the launcher stopped unexpectedly")
        return 1
    finally:
        mutex.release()
        logger.info("launcher stopped")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
