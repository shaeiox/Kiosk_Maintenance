"""Reusable widgets for the maintenance panels."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QIntValidator
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

MAX_COLUMN_WIDTH = 420


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


class KeyValueTable(QTableWidget):
    """Two-column property/value view for dictionary results."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(0, 2, parent)
        self.setHorizontalHeaderLabels(["Property", "Value"])
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setAlternatingRowColors(True)
        self.verticalHeader().setVisible(False)
        self.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)

    def set_data(self, mapping: dict[str, Any]) -> None:
        self.setRowCount(0)
        for key, value in mapping.items():
            row = self.rowCount()
            self.insertRow(row)
            self.setItem(row, 0, QTableWidgetItem(_cell(key)))
            self.setItem(row, 1, QTableWidgetItem(_cell(value)))
        self.resizeRowsToContents()


class DataTable(QTableWidget):
    """Sortable table for list-of-dictionary results."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(0, 0, parent)
        self._rows: list[dict[str, Any]] = []
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.setAlternatingRowColors(True)
        self.setSortingEnabled(True)
        self.verticalHeader().setVisible(False)

    def set_table(self, columns: list[str], rows: list[dict[str, Any]]) -> None:
        self.setSortingEnabled(False)
        self.clear()
        self._rows = list(rows)
        self.setColumnCount(len(columns))
        self.setHorizontalHeaderLabels(columns)
        self.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            for column_index, column in enumerate(columns):
                item = QTableWidgetItem(_cell(row.get(column)))
                item.setToolTip(_cell(row.get(column)))
                if column_index == 0:
                    item.setData(Qt.ItemDataRole.UserRole, dict(row))
                self.setItem(row_index, column_index, item)
        self.resizeColumnsToContents()
        for index in range(len(columns)):
            if self.columnWidth(index) > MAX_COLUMN_WIDTH:
                self.setColumnWidth(index, MAX_COLUMN_WIDTH)
        self.setSortingEnabled(True)

    def selected_row(self) -> dict[str, Any] | None:
        row = self.currentRow()
        if row < 0 or row >= self.rowCount():
            return None
        first_item = self.item(row, 0)
        if first_item is not None:
            payload = first_item.data(Qt.ItemDataRole.UserRole)
            if isinstance(payload, dict):
                return payload
        return self._rows[row] if row < len(self._rows) else None

    def row_count(self) -> int:
        return len(self._rows)


class OutputPane(QPlainTextEdit):
    """Read-only console output with a monospace font."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.setFont(QFont("Consolas", 10))

    def show_result(self, stdout: str, stderr: str) -> None:
        parts: list[str] = []
        if stdout:
            parts.append(stdout.rstrip("\n"))
        if stderr:
            parts.append("--- stderr ---")
            parts.append(stderr.rstrip("\n"))
        self.setPlainText("\n".join(parts) if parts else "(no output)")
        self.moveCursor(self.textCursor().MoveOperation.Start)


class ActionForm(QWidget):
    """Builds input widgets from an action's parameter declarations."""

    def __init__(self, params: list[dict[str, Any]] | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._params = list(params or [])
        self._inputs: dict[str, QWidget] = {}
        layout = QFormLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        for param in self._params:
            widget = self._build_input(param)
            self._inputs[param["name"]] = widget
            label = QLabel(param["name"] + (" *" if param.get("required", True) else ""))
            label.setToolTip(param.get("description", ""))
            layout.addRow(label, widget)
        if not self._params:
            layout.addRow(QLabel("This action takes no parameters."))

    def _build_input(self, param: dict[str, Any]) -> QWidget:
        kind = param.get("type", "string")
        default = param.get("default")
        if kind == "choice":
            combo = QComboBox()
            choices = list(param.get("choices") or [])
            if not param.get("required", True) and default is None:
                combo.addItem("", "")
            for choice in choices:
                combo.addItem(choice, choice)
            if default is not None:
                index = combo.findData(default)
                if index >= 0:
                    combo.setCurrentIndex(index)
            return combo
        if kind == "boolean":
            checkbox = QCheckBox()
            checkbox.setChecked(bool(default))
            return checkbox
        edit = QLineEdit()
        edit.setPlaceholderText(param.get("description", ""))
        edit.setMaxLength(int(param.get("max_length", 256)))
        if kind == "integer":
            minimum = param.get("minimum")
            maximum = param.get("maximum")
            edit.setValidator(
                QIntValidator(
                    int(minimum) if minimum is not None else -(2**31),
                    int(maximum) if maximum is not None else 2**31 - 1,
                )
            )
        if default is not None:
            edit.setText(_cell(default))
        return edit

    def values(self) -> dict[str, Any]:
        """Return the current values; empty optional fields are omitted."""

        values: dict[str, Any] = {}
        for param in self._params:
            widget = self._inputs[param["name"]]
            if isinstance(widget, QComboBox):
                data = widget.currentData()
                if data not in (None, ""):
                    values[param["name"]] = data
            elif isinstance(widget, QCheckBox):
                values[param["name"]] = widget.isChecked()
            else:
                text = widget.text().strip()
                if text:
                    values[param["name"]] = text
        return values

    def validate(self) -> str:
        """Return an error message for missing required fields, or an empty string."""

        values = self.values()
        for param in self._params:
            if param.get("required", True) and param.get("default") is None and param["name"] not in values:
                return f"'{param['name']}' is required."
        return ""

    def focus_first(self) -> None:
        for widget in self._inputs.values():
            if isinstance(widget, QLineEdit):
                widget.setFocus()
                return


def privilege_badge(privilege: str) -> str:
    return {"read": "read-only", "standard": "operator", "privileged": "privileged"}.get(privilege, privilege)


def make_label(text: str, object_name: str = "", *, word_wrap: bool = False) -> QLabel:
    label = QLabel(text)
    if object_name:
        label.setObjectName(object_name)
    label.setWordWrap(word_wrap)
    return label


def vertical_container(
    *widgets: QWidget, spacing: int = 8, margins: tuple[int, int, int, int] = (0, 0, 0, 0)
) -> QWidget:
    container = QWidget()
    layout = QVBoxLayout(container)
    layout.setSpacing(spacing)
    layout.setContentsMargins(*margins)
    for widget in widgets:
        layout.addWidget(widget)
    return container


def align_left(widget: QWidget) -> QWidget:
    widget.setAlignment(Qt.AlignmentFlag.AlignLeft)
    return widget
