"""Power Management panel."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ui.async_task import run_async
from ui.components.action_panel import authorize
from ui.components.dialogs import describe_error
from ui.components.widgets import privilege_badge
from ui.maintenance_client import MaintenanceClient

PREFERRED_ORDER = ("power.restart", "power.shutdown", "power.sleep", "power.cancel_shutdown")


class PowerPanel(QWidget):
    """One card per power action; every action except cancel is privileged."""

    session_changed = Signal()

    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._client = client
        self._buttons: list[QPushButton] = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        title = QLabel("Power Management")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)
        note = QLabel(
            "Restart and shutdown are scheduled with a five second delay so that a pending "
            "action can still be cancelled. Privileged actions require a password confirmation."
        )
        note.setObjectName("Muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        grid = QGridLayout()
        grid.setSpacing(12)
        actions = {entry["id"]: entry for entry in client.actions("power")}
        ordered = [actions[action_id] for action_id in PREFERRED_ORDER if action_id in actions]
        ordered += [entry for action_id, entry in sorted(actions.items()) if action_id not in PREFERRED_ORDER]
        for index, entry in enumerate(ordered):
            grid.addWidget(self._card(entry), index // 2, index % 2)
        layout.addLayout(grid)
        layout.addStretch(1)
        self.status_label = QLabel("")
        self.status_label.setObjectName("Muted")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

    def _card(self, entry: dict[str, Any]) -> QWidget:
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)
        title = QLabel(entry["title"])
        title.setObjectName("SectionTitle")
        layout.addWidget(title)
        description = QLabel(entry.get("description", ""))
        description.setObjectName("Muted")
        description.setWordWrap(True)
        layout.addWidget(description)
        badge = QLabel(privilege_badge(entry["privilege"]))
        badge.setObjectName("BadgeElevated" if entry["privilege"] == "privileged" else "Badge")
        layout.addWidget(badge)
        button = QPushButton(entry["title"])
        if entry["privilege"] == "privileged":
            button.setObjectName("Danger")
        button.clicked.connect(lambda _checked=False, action=entry: self._run(action))
        layout.addWidget(button)
        self._buttons.append(button)
        return card

    def _run(self, entry: dict[str, Any]) -> None:
        allowed, confirmed = authorize(self._client, self, entry)
        if not allowed:
            self._set_status("Operation cancelled.")
            return
        for button in self._buttons:
            button.setEnabled(False)
        self._set_status(f"Running {entry['title']}…")
        run_async(
            self,
            lambda: self._client.execute(entry["id"], {}, confirm=confirmed),
            self._on_result,
            self._on_error,
        )

    def _set_status(self, text: str, *, error: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setObjectName("Error" if error else "Muted")
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)

    def _on_result(self, result: Any) -> None:
        for button in self._buttons:
            button.setEnabled(True)
        self.session_changed.emit()
        self._set_status(
            str(result.get("stdout") or "").strip() or "Done.", error=not result.get("ok", False)
        )

    def _on_error(self, exc: BaseException) -> None:
        for button in self._buttons:
            button.setEnabled(True)
        self._set_status(describe_error(exc), error=True)
