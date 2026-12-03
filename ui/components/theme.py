"""Dark theme for the maintenance UI (FR-02)."""

from __future__ import annotations

from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

BACKGROUND = "#121417"
SURFACE = "#1b1f24"
SURFACE_ALT = "#232830"
BORDER = "#2f3640"
TEXT = "#e6e9ee"
TEXT_MUTED = "#9aa4b2"
ACCENT = "#3b82f6"
ACCENT_HOVER = "#60a5fa"
DANGER = "#ef4444"
WARNING = "#f59e0b"
SUCCESS = "#22c55e"

STYLESHEET = f"""
QWidget {{
    background-color: {BACKGROUND};
    color: {TEXT};
    font-size: 14px;
}}
QMainWindow, QDialog {{ background-color: {BACKGROUND}; }}
QFrame#Card {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: 10px;
}}
QLabel#Title {{ font-size: 24px; font-weight: 600; }}
QLabel#Subtitle {{ color: {TEXT_MUTED}; font-size: 13px; }}
QLabel#SectionTitle {{ font-size: 17px; font-weight: 600; }}
QLabel#Error {{ color: {DANGER}; }}
QLabel#Muted {{ color: {TEXT_MUTED}; }}
QLabel#Badge {{
    background-color: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 10px;
    padding: 2px 10px;
    color: {TEXT_MUTED};
}}
QLabel#BadgeElevated {{ border-color: {WARNING}; color: {WARNING}; }}
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTableWidget, QListWidget {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 6px 8px;
    selection-background-color: {ACCENT};
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {{
    border-color: {ACCENT};
}}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled, QPushButton:disabled {{
    color: {TEXT_MUTED};
    background-color: {SURFACE_ALT};
}}
QPushButton {{
    background-color: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 7px 16px;
    font-weight: 600;
}}
QPushButton:hover {{ border-color: {ACCENT_HOVER}; }}
QPushButton#Primary {{ background-color: {ACCENT}; border-color: {ACCENT}; color: #ffffff; }}
QPushButton#Primary:hover {{ background-color: {ACCENT_HOVER}; border-color: {ACCENT_HOVER}; }}
QPushButton#Danger {{ border-color: {DANGER}; color: {DANGER}; }}
QPushButton#Danger:hover {{ background-color: {DANGER}; color: #ffffff; }}
QHeaderView::section {{
    background-color: {SURFACE_ALT};
    border: none;
    border-bottom: 1px solid {BORDER};
    padding: 6px 8px;
    font-weight: 600;
}}
QTableWidget {{ gridline-color: {BORDER}; }}
QTableWidget::item:selected, QListWidget::item:selected {{
    background-color: {ACCENT};
    color: #ffffff;
}}
QListWidget::item {{ padding: 10px 12px; border-radius: 6px; }}
QListWidget::item:hover {{ background-color: {SURFACE_ALT}; }}
QTabWidget::pane {{ border: 1px solid {BORDER}; }}
QScrollBar:vertical {{ background: {BACKGROUND}; width: 12px; margin: 0; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 6px; min-height: 24px; }}
QScrollBar:horizontal {{ background: {BACKGROUND}; height: 12px; margin: 0; }}
QScrollBar::handle:horizontal {{ background: {BORDER}; border-radius: 6px; min-width: 24px; }}
QToolTip {{ background-color: {SURFACE_ALT}; color: {TEXT}; border: 1px solid {BORDER}; }}
"""


def apply_dark_theme(app: QApplication) -> None:
    """Apply the dark palette and stylesheet to the whole application."""

    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.Window, QColor(BACKGROUND))
    palette.setColor(QPalette.WindowText, QColor(TEXT))
    palette.setColor(QPalette.Base, QColor(SURFACE))
    palette.setColor(QPalette.AlternateBase, QColor(SURFACE_ALT))
    palette.setColor(QPalette.ToolTipBase, QColor(SURFACE_ALT))
    palette.setColor(QPalette.ToolTipText, QColor(TEXT))
    palette.setColor(QPalette.Text, QColor(TEXT))
    palette.setColor(QPalette.Button, QColor(SURFACE_ALT))
    palette.setColor(QPalette.ButtonText, QColor(TEXT))
    palette.setColor(QPalette.BrightText, QColor(DANGER))
    palette.setColor(QPalette.Highlight, QColor(ACCENT))
    palette.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    palette.setColor(QPalette.PlaceholderText, QColor(TEXT_MUTED))
    app.setPalette(palette)
    app.setStyleSheet(STYLESHEET)
    font = QFont("Segoe UI", 10)
    app.setFont(font)
