# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for Windows Maintenance Mode.

Builds all four executables into a single shared distribution directory
``dist/KioskMaintenance/`` so the Python runtime and third-party libraries are
stored once in ``_internal/`` rather than duplicated across four one-file
archives:

* ``KioskMaintenanceService.exe``  — Windows Service (LocalSystem, Session 0)
* ``KioskMaintenanceLauncher.exe`` — Hotkey daemon (kiosk user session, no console)
* ``KioskMaintenanceUI.exe``       — PySide6 maintenance UI (kiosk user session, no console)
* ``KioskMaintenanceAdmin.exe``    — Administrator CLI (credentials, config, audit, doctor)

Build from the repository root on Windows 10 Enterprise (Python 3.12)::

    pyinstaller --noconfirm --clean packaging/kiosk_maintenance.spec
"""

from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent

WIN32_HIDDEN = [
    "_cffi_backend",
    "argon2",
    "psutil",
    "pywintypes",
    "servicemanager",
    "win32api",
    "win32con",
    "win32event",
    "win32evtlog",
    "win32evtlogutil",
    "win32file",
    "win32gui",
    "win32pipe",
    "win32process",
    "win32security",
    "win32service",
    "win32serviceutil",
    "win32timezone",
    "win32ts",
]

EXCLUDED_MODULES = [
    "matplotlib",
    "numpy",
    "pandas",
    "PIL",
    "pytest",
    "ruff",
    "scipy",
    "tkinter",
    "PySide6.Qt3DAnimation",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtBluetooth",
    "PySide6.QtCharts",
    "PySide6.QtDataVisualization",
    "PySide6.QtDesigner",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtNetwork",
    "PySide6.QtOpenGL",
    "PySide6.QtPdf",
    "PySide6.QtPositioning",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtSensors",
    "PySide6.QtSerialPort",
    "PySide6.QtSql",
    "PySide6.QtSvg",
    "PySide6.QtTest",
    "PySide6.QtWebChannel",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebSockets",
    "PySide6.QtXml",
]

service_a = Analysis(
    [str(ROOT / "service" / "service.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=WIN32_HIDDEN,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDED_MODULES + ["PySide6"],
    noarchive=False,
)

launcher_a = Analysis(
    [str(ROOT / "launcher" / "main.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=["pywintypes", "win32api", "win32con", "win32event", "win32gui", "win32process"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDED_MODULES + ["PySide6"],
    noarchive=False,
)

ui_a = Analysis(
    [str(ROOT / "ui" / "app.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=[
        "_cffi_backend",
        "argon2",
        "pywintypes",
        "win32api",
        "win32con",
        "win32event",
        "win32file",
        "win32gui",
        "win32pipe",
        "win32security",
        "PySide6.QtCore",
        "PySide6.QtGui",
        "PySide6.QtWidgets",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDED_MODULES,
    noarchive=False,
)

admin_a = Analysis(
    [str(ROOT / "tools" / "admin_cli.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=["_cffi_backend", "argon2", "pywintypes", "win32api", "win32con", "win32security"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDED_MODULES + ["PySide6"],
    noarchive=False,
)

MERGE(
    (service_a, "service", "KioskMaintenanceService"),
    (launcher_a, "launcher", "KioskMaintenanceLauncher"),
    (ui_a, "ui", "KioskMaintenanceUI"),
    (admin_a, "admin", "KioskMaintenanceAdmin"),
)

service_pyz = PYZ(service_a.pure)
service_exe = EXE(
    service_pyz,
    service_a.scripts,
    [],
    exclude_binaries=True,
    name="KioskMaintenanceService",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

launcher_pyz = PYZ(launcher_a.pure)
launcher_exe = EXE(
    launcher_pyz,
    launcher_a.scripts,
    [],
    exclude_binaries=True,
    name="KioskMaintenanceLauncher",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)

ui_pyz = PYZ(ui_a.pure)
ui_exe = EXE(
    ui_pyz,
    ui_a.scripts,
    [],
    exclude_binaries=True,
    name="KioskMaintenanceUI",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)

admin_pyz = PYZ(admin_a.pure)
admin_exe = EXE(
    admin_pyz,
    admin_a.scripts,
    [],
    exclude_binaries=True,
    name="KioskMaintenanceAdmin",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

coll = COLLECT(
    service_exe,
    service_a.binaries,
    service_a.datas,
    launcher_exe,
    launcher_a.binaries,
    launcher_a.datas,
    ui_exe,
    ui_a.binaries,
    ui_a.datas,
    admin_exe,
    admin_a.binaries,
    admin_a.datas,
    strip=False,
    upx=False,
    name="KioskMaintenance",
)
