"""Command Console panel: interactive PowerShell/CMD terminal + shortcuts sidebar."""

from __future__ import annotations

import html
import os
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont, QKeyEvent, QTextCursor
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from core.models import Role
from ui.async_task import run_async
from ui.components.action_panel import authorize
from ui.components.dialogs import describe_error
from ui.components.widgets import ActionForm
from ui.maintenance_client import MaintenanceClient

MAX_HISTORY = 200
MAX_TERMINAL_BLOCKS = 5000
MAX_TERMINAL_CHARS = 2_000_000
CONSOLE_SPEC = {
    "title": "Administrator console",
    "privilege": "privileged",
    "confirm": False,
}

_INSERT_SNIPPETS: dict[str, str] = {
    "console.cmd.systeminfo": "systeminfo.exe",
    "console.cmd.tasklist": "tasklist.exe /v",
    "console.cmd.driverquery": "driverquery.exe /v",
    "console.cmd.netstat": "netstat.exe -ano",
    "console.cmd.whoami": "whoami.exe /all",
    "console.cmd.sc_query": "sc.exe query state= all",
    "console.cmd.sc_config": "sc.exe qc EventLog",
    "console.cmd.netsh_interfaces": "netsh.exe interface show interface",
    "console.ps.get_service": "Get-Service | Sort-Object Status, DisplayName | Format-Table -AutoSize",
    "console.ps.get_process": (
        "Get-Process | Sort-Object WorkingSet64 -Descending "
        "| Select-Object -First 25 | Format-Table -AutoSize"
    ),
    "console.ps.get_hotfix": "Get-HotFix | Sort-Object InstalledOn -Descending",
    "console.ps.scheduled_tasks": "Get-ScheduledTask | Select-Object TaskName, TaskPath, State",
    "console.ps.network_adapters": "Get-NetAdapter | Format-Table -AutoSize",
    "console.ps.ip_addresses": "Get-NetIPAddress | Format-Table -AutoSize",
    "console.ps.computer_info": "Get-ComputerInfo | Select-Object WindowsProductName, OsVersion, CsName",
    "console.ps.eventlog": "Get-EventLog -LogName System -Newest 30 | Format-Table -AutoSize",
    "console.ps.startup_commands": (
        "Get-CimInstance Win32_StartupCommand | Format-Table Name, Command, Location"
    ),
    "console.ps.kiosk_shell": (
        r'Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" '
        "| Select-Object Shell, Userinit, AutoAdminLogon"
    ),
}


def _default_cwd_display() -> str:
    if os.name == "nt":
        root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        sys32 = os.path.join(root, "System32")
        return sys32 if os.path.isdir(sys32) else root
    return os.getcwd()


def _shorten_path(path: str, limit: int = 26) -> str:
    if len(path) <= limit:
        return path
    return "…" + path[-(limit - 1) :]


class TerminalInput(QLineEdit):
    """Command line input with Up/Down arrow history and Esc line clear."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._history: list[str] = []
        self._cursor = 0
        self._draft = ""
        self.setFont(QFont("Consolas", 10))
        self.setMaxLength(8192)

    def record(self, command: str) -> None:
        if not command:
            return
        if not self._history or self._history[-1] != command:
            self._history.append(command)
            if len(self._history) > MAX_HISTORY:
                del self._history[0]
        self._cursor = len(self._history)
        self._draft = ""

    def keyPressEvent(self, event: QKeyEvent) -> None:
        key = event.key()
        if key == Qt.Key.Key_Up:
            if self._history and self._cursor > 0:
                if self._cursor == len(self._history):
                    self._draft = self.text()
                self._cursor -= 1
                self.setText(self._history[self._cursor])
                self.end(False)
            event.accept()
            return
        if key == Qt.Key.Key_Down:
            if self._cursor < len(self._history):
                self._cursor += 1
                text = self._draft if self._cursor == len(self._history) else self._history[self._cursor]
                self.setText(text)
                self.end(False)
            event.accept()
            return
        if key == Qt.Key.Key_Escape:
            if self.text():
                self.clear()
                self._cursor = len(self._history)
            event.accept()
            return
        super().keyPressEvent(event)


class ConsolePanel(QWidget):
    """Interactive PowerShell / CMD terminal with a side panel of quick shortcuts."""

    session_changed = Signal()
    exit_requested = Signal()

    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._client = client
        self._busy = False
        settings = client.ipc.console_settings
        self._console_enabled = bool(settings.get("enabled", False))
        self._cwd = str(settings.get("default_cwd") or _default_cwd_display())
        self._actions = sorted(client.actions("console"), key=lambda entry: entry["title"].lower())
        self._shortcut_form: ActionForm | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._build_terminal_pane())
        splitter.addWidget(self._build_shortcuts_pane())
        splitter.setStretchFactor(0, 7)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([760, 340])
        root.addWidget(splitter, stretch=1)

        self.status_label = QLabel("")
        self.status_label.setObjectName("Muted")
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        self._print_banner()
        self._populate_shortcuts("")
        self._update_prompt_label()
        self._set_busy(False)

    # -- UI construction --------------------------------------------------- #
    def _build_terminal_pane(self) -> QWidget:
        pane = QFrame()
        pane.setObjectName("Card")
        layout = QVBoxLayout(pane)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        header = QHBoxLayout()
        header.setSpacing(8)
        self.terminal_title = QLabel("PowerShell")
        self.terminal_title.setObjectName("SectionTitle")
        header.addWidget(self.terminal_title)
        header.addStretch(1)

        shell_label = QLabel("Shell:")
        shell_label.setObjectName("Muted")
        header.addWidget(shell_label)
        self.shell_combo = QComboBox()
        self.shell_combo.addItem("PowerShell", "powershell")
        self.shell_combo.addItem("Command Prompt (CMD)", "cmd")
        self.shell_combo.currentIndexChanged.connect(lambda _idx: self._update_prompt_label())
        header.addWidget(self.shell_combo)

        self.clear_button = QPushButton("Clear")
        self.clear_button.clicked.connect(self.clear_terminal)
        header.addWidget(self.clear_button)
        layout.addLayout(header)

        warning = QLabel(
            "Admin only · Service-account privileges · Commands are logged; do not type secrets."
        )
        warning.setObjectName("Muted")
        warning.setWordWrap(True)
        layout.addWidget(warning)

        self.terminal_output = QPlainTextEdit()
        self.terminal_output.setReadOnly(True)
        self.terminal_output.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.terminal_output.setMaximumBlockCount(MAX_TERMINAL_BLOCKS)
        self.terminal_output.setFont(QFont("Consolas", 10))
        self.terminal_output.setStyleSheet(
            "QPlainTextEdit { background-color: #0b0f16; color: #e5e9f0; "
            "border: 1px solid #252d3a; border-radius: 6px; padding: 8px; }"
        )
        layout.addWidget(self.terminal_output, stretch=1)

        prompt_row = QHBoxLayout()
        prompt_row.setSpacing(8)
        self.prompt_label = QLabel("PS>")
        self.prompt_label.setFont(QFont("Consolas", 10))
        self.prompt_label.setStyleSheet("color: #58a6ff; font-weight: 600;")
        prompt_row.addWidget(self.prompt_label)

        self.command_input = TerminalInput()
        self.command_input.setPlaceholderText(
            "Type any PowerShell command (Up/Down for history, 'cls' to clear, 'exit' to close)…"
        )
        self.command_input.returnPressed.connect(self._submit_terminal_command)
        prompt_row.addWidget(self.command_input, stretch=1)

        self.send_button = QPushButton("Run")
        self.send_button.setObjectName("Primary")
        self.send_button.clicked.connect(self._submit_terminal_command)
        prompt_row.addWidget(self.send_button)
        layout.addLayout(prompt_row)

        return pane

    def _build_shortcuts_pane(self) -> QWidget:
        pane = QFrame()
        pane.setObjectName("Card")
        layout = QVBoxLayout(pane)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        title = QLabel("Shortcuts · شورت‌کات‌ها")  # noqa: RUF001 - Persian label
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        hint = QLabel("Double-click a shortcut to run it in the terminal, or insert it to edit.")
        hint.setObjectName("Muted")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Filter shortcuts (e.g. whoami, service, netstat)…")
        self.filter_edit.textChanged.connect(self._populate_shortcuts)
        layout.addWidget(self.filter_edit)

        self.shortcut_list = QListWidget()
        self.shortcut_list.currentItemChanged.connect(self._on_shortcut_selected)
        self.shortcut_list.itemDoubleClicked.connect(lambda _item: self.run_selected_shortcut())
        layout.addWidget(self.shortcut_list, stretch=1)

        self.shortcut_desc = QLabel("")
        self.shortcut_desc.setObjectName("Muted")
        self.shortcut_desc.setWordWrap(True)
        layout.addWidget(self.shortcut_desc)

        self.form_container = QWidget()
        self.form_layout = QVBoxLayout(self.form_container)
        self.form_layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.form_container)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.insert_button = QPushButton("Insert to Prompt")
        self.insert_button.clicked.connect(self.insert_selected_shortcut)
        btn_row.addWidget(self.insert_button)

        self.run_shortcut_button = QPushButton("Run in Terminal")
        self.run_shortcut_button.setObjectName("Primary")
        self.run_shortcut_button.clicked.connect(self.run_selected_shortcut)
        btn_row.addWidget(self.run_shortcut_button)
        layout.addLayout(btn_row)
        return pane

    # -- lifecycle & helpers ----------------------------------------------- #
    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        if self.command_input.isEnabled():
            self.command_input.setFocus()

    def current_shell(self) -> str:
        return str(self.shell_combo.currentData() or "powershell")

    def _can_shell(self) -> bool:
        session = self._client.session
        return self._console_enabled and session is not None and Role.parse(session.role) is Role.ADMIN

    def _update_prompt_label(self) -> None:
        self.terminal_title.setText("PowerShell" if self.current_shell() == "powershell" else "CMD Terminal")
        prefix = "PS" if self.current_shell() == "powershell" else "CMD"
        short = _shorten_path(self._cwd)
        self.prompt_label.setText(f"{prefix} {short}>")
        self.prompt_label.setToolTip(self._cwd)
        if not self._console_enabled:
            hint = "Administrator console disabled/unavailable on the service; shortcuts still work."
        elif not self._can_shell():
            hint = "An admin account is required; use the shortcuts on the right."
        else:
            hint = f"Enter a {prefix} command · ↑/↓ history · cls · exit"
        self.command_input.setPlaceholderText(hint)

    def _print_banner(self) -> None:
        self.terminal_output.clear()
        self._append_html(
            '<span style="color:#58a6ff;font-weight:600;">'
            "Windows Maintenance Mode — Command Console</span><br>"
            '<span style="color:#8b949e;">'
            "Enter to run · ↑/↓ history · cls clears · exit closes Maintenance Mode.<br>"
            "Each command starts a fresh shell; the filesystem directory is retained.<br>"
            "Output on completion; interactive prompts are not supported.</span><br>"
        )

    def clear_terminal(self) -> None:
        self._print_banner()
        self.command_input.setFocus()

    def _append_html(self, fragment: str) -> None:
        cursor = self.terminal_output.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertHtml(fragment)
        cursor.insertBlock()
        excess = self.terminal_output.document().characterCount() - MAX_TERMINAL_CHARS
        if excess > 0:
            trim = QTextCursor(self.terminal_output.document())
            trim.setPosition(0)
            trim.setPosition(excess, QTextCursor.MoveMode.KeepAnchor)
            trim.removeSelectedText()
        self.terminal_output.setTextCursor(cursor)
        self.terminal_output.ensureCursorVisible()

    def _append_command_echo(self, prompt: str, command_text: str) -> None:
        escaped_prompt = html.escape(prompt)
        escaped_cmd = html.escape(command_text)
        self._append_html(
            f'<span style="color:#58a6ff;font-weight:600;">{escaped_prompt}</span> '
            f'<span style="color:#f0f6fc;font-weight:600;">{escaped_cmd}</span>'
        )

    def _append_execution_output(self, result: dict[str, Any]) -> None:
        stdout = str(result.get("stdout") or "").rstrip("\r\n")
        stderr = str(result.get("stderr") or "").rstrip("\r\n")
        if stdout:
            self._append_html(
                '<pre style="margin:0;color:#e5e9f0;font-family:Consolas,monospace;">'
                f"{html.escape(stdout)}</pre>"
            )
        if stderr:
            self._append_html(
                '<pre style="margin:0;color:#ff7b72;font-family:Consolas,monospace;">'
                f"{html.escape(stderr)}</pre>"
            )
        if result.get("truncated"):
            self._append_html('<span style="color:#d29922;">[Output truncated by the service limit]</span>')
        exit_code = result.get("exit_code", 0)
        duration = result.get("duration_ms", 0)
        if exit_code not in (0, None):
            self._append_html(f'<span style="color:#ff7b72;">[exit code {exit_code} · {duration} ms]</span>')

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        can_shell = self._can_shell()
        self.command_input.setEnabled(can_shell)
        self.send_button.setEnabled(not busy and can_shell)
        self.shell_combo.setEnabled(not busy and can_shell)
        spec = self.selected_shortcut()
        self.run_shortcut_button.setEnabled(not busy and spec is not None)
        self.insert_button.setEnabled(
            not busy and can_shell and spec is not None and spec["id"] in _INSERT_SNIPPETS
        )
        self.send_button.setText("Running…" if busy else "Run")

    def _set_status(self, text: str, *, error: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setObjectName("Error" if error else "Muted")
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)

    # -- interactive terminal execution ------------------------------------ #
    def _submit_terminal_command(self) -> None:
        raw = self.command_input.text()
        stripped = raw.strip()
        if not stripped:
            return
        lowered = stripped.casefold()
        if lowered == "exit":
            self.command_input.clear()
            self.exit_requested.emit()
            return
        if lowered in ("cls", "clear", "clear-host"):
            self.command_input.record(raw)
            self.command_input.clear()
            self.clear_terminal()
            return
        if self._busy or not self._can_shell():
            return
        allowed, _ = authorize(self._client, self, CONSOLE_SPEC)
        if not allowed:
            self._set_status("Command cancelled.")
            return
        self.command_input.record(raw)
        self.command_input.clear()

        shell = self.current_shell()
        prefix = "PS" if shell == "powershell" else "CMD"
        self._append_command_echo(f"{prefix} {self._cwd}>", raw)
        self._set_busy(True)
        self._set_status(f"Running in {shell}…")
        cwd = self._cwd
        run_async(
            self,
            lambda: self._client.console(raw, shell=shell, cwd=cwd),
            self._on_console_result,
            self._on_error,
        )

    def _on_console_result(self, result: Any) -> None:
        self._set_busy(False)
        self.session_changed.emit()
        if isinstance(result, dict):
            data = result.get("data")
            if isinstance(data, dict) and data.get("cwd"):
                self._cwd = str(data["cwd"])
                self._update_prompt_label()
            self._append_execution_output(result)
            ok = bool(result.get("ok", False))
            self._set_status(
                f"Exit code: {result.get('exit_code')}   ·   Duration: {result.get('duration_ms')} ms"
                f"   ·   CWD: {self._cwd}",
                error=not ok,
            )
        if self.command_input.isEnabled():
            self.command_input.setFocus()

    # -- shortcuts sidebar ------------------------------------------------- #
    def _populate_shortcuts(self, query: str) -> None:
        needle = query.strip().lower()
        current_id = self._selected_shortcut_id()
        self.shortcut_list.clear()
        restore_row = 0
        for entry in self._actions:
            haystack = f"{entry['id']} {entry['title']} {entry.get('description', '')}".lower()
            if needle and needle not in haystack:
                continue
            badge = "PS" if entry["shell"] == "powershell" else "CMD"
            item = QListWidgetItem(f"[{badge}]  {entry['title']}")
            item.setData(Qt.ItemDataRole.UserRole, entry["id"])
            item.setToolTip(f"{entry['id']} — {entry.get('description', '')}")
            self.shortcut_list.addItem(item)
            if entry["id"] == current_id:
                restore_row = self.shortcut_list.count() - 1
        if self.shortcut_list.count() > 0:
            self.shortcut_list.setCurrentRow(restore_row)
        else:
            self._on_shortcut_selected(None, None)

    def _selected_shortcut_id(self) -> str | None:
        item = self.shortcut_list.currentItem()
        if item is None:
            return None
        value = item.data(Qt.ItemDataRole.UserRole)
        return str(value) if value else None

    def selected_shortcut(self) -> dict[str, Any] | None:
        action_id = self._selected_shortcut_id()
        return self._client.action(action_id) if action_id else None

    def select_shortcut(self, action_id: str) -> bool:
        for idx in range(self.shortcut_list.count()):
            item = self.shortcut_list.item(idx)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == action_id:
                self.shortcut_list.setCurrentRow(idx)
                return True
        return False

    def _on_shortcut_selected(
        self, _current: QListWidgetItem | None, _previous: QListWidgetItem | None
    ) -> None:
        while self.form_layout.count():
            child = self.form_layout.takeAt(0)
            widget = child.widget()
            if widget is not None:
                widget.deleteLater()
        self._shortcut_form = None
        spec = self.selected_shortcut()
        if spec is None:
            self.shortcut_desc.setText("No matching shortcut.")
            self.run_shortcut_button.setEnabled(False)
            self.insert_button.setEnabled(False)
            return
        self.shortcut_desc.setText(f"{spec.get('description', '')} ({spec['id']})")
        params = spec.get("params") or []
        if params:
            self._shortcut_form = ActionForm(params, self.form_container)
            self.form_layout.addWidget(self._shortcut_form)
        self._set_busy(self._busy)

    def insert_selected_shortcut(self) -> None:
        spec = self.selected_shortcut()
        if self._busy or not self._can_shell() or spec is None or spec["id"] not in _INSERT_SNIPPETS:
            return
        snippet = _INSERT_SNIPPETS[spec["id"]]
        params = self._shortcut_form.values() if self._shortcut_form is not None else {}
        service = str(params.get("name", "EventLog"))
        # Insert mirrors the form's values but does not execute anything. Quotes
        # are escaped for the selected shell rather than silently changing it.
        quoted_service = service.replace("'", "''")
        if spec["id"] == "console.cmd.sc_query":
            snippet = f'sc.exe query "{service}"'
        elif spec["id"] == "console.cmd.sc_config":
            snippet = f'sc.exe qc "{service}"'
        elif spec["id"] == "console.ps.get_service" and params.get("name"):
            snippet = f"Get-Service -Name '{quoted_service}' | Format-List *"
        elif spec["id"] == "console.ps.get_process" and params.get("name"):
            name = str(params["name"]).replace("'", "''")
            snippet = f"Get-Process -Name '{name}' | Format-List *"
        elif spec["id"] == "console.ps.eventlog":
            log = str(params.get("log", "System")).replace("'", "''")
            count = str(params.get("max", 50))
            snippet = f"Get-WinEvent -LogName '{log}' -MaxEvents {count} | Format-List"
        self.shell_combo.setCurrentIndex(self.shell_combo.findData(spec["shell"]))
        self.command_input.setText(snippet)
        self.command_input.setFocus()
        self.command_input.end(False)

    def run_selected_shortcut(self) -> None:
        if self._busy:
            return
        spec = self.selected_shortcut()
        if spec is None:
            return
        params: dict[str, Any] = {}
        if self._shortcut_form is not None:
            problem = self._shortcut_form.validate()
            if problem:
                self._set_status(problem, error=True)
                return
            params = self._shortcut_form.values()
        allowed, confirmed = authorize(self._client, self, spec)
        if not allowed:
            self._set_status("Shortcut cancelled.")
            return
        label = f"[Shortcut] {spec['title']} ({spec['id']})"
        shell_label = "PS" if spec["shell"] == "powershell" else "CMD"
        self._append_command_echo(f"{shell_label}>", label)
        self._set_busy(True)
        self._set_status(f"Running shortcut {spec['title']}…")
        action_id = spec["id"]
        run_async(
            self,
            lambda: self._client.execute(action_id, params, confirm=confirmed),
            self._on_shortcut_result,
            self._on_error,
        )

    def _on_shortcut_result(self, result: Any) -> None:
        self._set_busy(False)
        self.session_changed.emit()
        if isinstance(result, dict):
            self._append_execution_output(result)
            ok = bool(result.get("ok", False))
            self._set_status(
                f"Shortcut {result.get('action_id')}   ·   Exit code: {result.get('exit_code')}"
                f"   ·   Duration: {result.get('duration_ms')} ms",
                error=not ok,
            )
        if self.command_input.isEnabled():
            self.command_input.setFocus()

    def _on_error(self, exc: BaseException) -> None:
        self._set_busy(False)
        message = describe_error(exc)
        self._append_html(f'<span style="color:#ff7b72;">Error: {html.escape(message)}</span>')
        self._set_status(message, error=True)
        if self.command_input.isEnabled():
            self.command_input.setFocus()
