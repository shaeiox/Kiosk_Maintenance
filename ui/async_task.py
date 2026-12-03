"""Run blocking calls off the GUI thread (NFR-01).

``run_async`` executes ``func`` in a thread-pool thread and delivers the result
or the exception to callbacks on the GUI thread, so a slow pipe round trip or
an Argon2 derivation never freezes the window.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal, Slot


class _TaskSignals(QObject):
    finished = Signal(object)
    failed = Signal(object)


class _Task(QRunnable):
    def __init__(self, func: Callable[[], Any]) -> None:
        super().__init__()
        self.signals = _TaskSignals()
        self._func = func

    def run(self) -> None:  # pragma: no cover - executed in a worker thread
        try:
            result = self._func()
        except BaseException as exc:  # noqa: BLE001 - forwarded to the GUI thread
            self.signals.failed.emit(exc)
        else:
            self.signals.finished.emit(result)


class _Bridge(QObject):
    """Lives in the GUI thread; converts worker signals into GUI-thread calls."""

    result_ready = Signal(object)
    task_failed = Signal(object)

    @Slot(object)
    def forward_result(self, value: object) -> None:
        try:
            self.result_ready.emit(value)
        finally:
            self.deleteLater()

    @Slot(object)
    def forward_failure(self, error: object) -> None:
        try:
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

    task = _Task(func)
    bridge = _Bridge(owner)
    task.signals.finished.connect(bridge.forward_result, Qt.ConnectionType.QueuedConnection)
    task.signals.failed.connect(bridge.forward_failure, Qt.ConnectionType.QueuedConnection)
    bridge.result_ready.connect(on_success)
    bridge.task_failed.connect(on_error)
    pool = QThreadPool.globalInstance()
    pool.start(task)
