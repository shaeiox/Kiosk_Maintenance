"""Run blocking calls off the GUI thread (NFR-01).

``run_async`` executes ``func`` in a daemon worker and delivers the result or
the exception to callbacks on the GUI thread. Workers deliberately do not use
Qt's global thread pool: its destructor waits for every runnable, which can
keep the UI process alive for a full IPC timeout after Exit. IPC is cancelled
on shutdown; a stuck connect/KDF call must not prevent the process from exiting.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QCoreApplication, QObject, Qt, Signal, Slot


class _TaskSignals(QObject):
    finished = Signal(object)
    failed = Signal(object)


class _Task:
    def __init__(self, func: Callable[[], Any], cancelled: threading.Event) -> None:
        self.cancelled = cancelled
        self.signals = _TaskSignals()
        self._func = func

    def run(self) -> None:  # pragma: no cover - executed in a worker thread
        if self.cancelled.is_set():
            return
        try:
            result = self._func()
        except BaseException as exc:  # noqa: BLE001 - forwarded to the GUI thread
            if not self.cancelled.is_set():
                with contextlib.suppress(RuntimeError):  # Qt may already be shutting down
                    self.signals.failed.emit(exc)
        else:
            if not self.cancelled.is_set():
                with contextlib.suppress(RuntimeError):
                    self.signals.finished.emit(result)


class _Bridge(QObject):
    """Lives in the GUI thread; converts worker signals into GUI-thread calls."""

    result_ready = Signal(object)
    task_failed = Signal(object)

    def __init__(self, owner: QObject) -> None:
        super().__init__(owner)
        self.cancelled = threading.Event()
        cancelled = self.cancelled
        self.destroyed.connect(lambda *_: cancelled.set())
        app = QCoreApplication.instance()
        if app is not None:
            app.aboutToQuit.connect(self.cancel)

    @Slot()
    def cancel(self) -> None:
        self.cancelled.set()

    @Slot(object)
    def forward_result(self, value: object) -> None:
        try:
            if not self.cancelled.is_set():
                self.result_ready.emit(value)
        finally:
            self.deleteLater()

    @Slot(object)
    def forward_failure(self, error: object) -> None:
        try:
            if not self.cancelled.is_set():
                self.task_failed.emit(error)
        finally:
            self.deleteLater()


def run_async(
    owner: QObject,
    func: Callable[[], Any],
    on_success: Callable[[Any], None],
    on_error: Callable[[BaseException], None],
) -> None:
    """Run ``func()`` in the background and call back on the GUI thread."""

    bridge = _Bridge(owner)
    task = _Task(func, bridge.cancelled)
    task.signals.finished.connect(bridge.forward_result, Qt.ConnectionType.QueuedConnection)
    task.signals.failed.connect(bridge.forward_failure, Qt.ConnectionType.QueuedConnection)
    bridge.result_ready.connect(on_success)
    bridge.task_failed.connect(on_error)
    threading.Thread(target=task.run, name="maintenance-ui-task", daemon=True).start()
