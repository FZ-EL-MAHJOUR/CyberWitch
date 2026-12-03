# PyInstaller recipe for CyberWitch.exe  (made by Fatima Zahra)
#
#   Build:  python packaging/build_exe.py
#
# "One folder" build: CyberWitch.exe + an _internal folder. It starts much faster than a
# single-file .exe (nothing to unpack at each launch) and is far less likely to be flagged
# by antivirus software, which matters for a security application.
from pathlib import Path

ROOT = Path(SPECPATH).parent  # noqa: F821 (SPECPATH is provided by PyInstaller)

datas = [
    (str(ROOT / "cyberwitch" / "assets"), "cyberwitch/assets"),
]

hiddenimports = [
    # watchdog picks its platform backend at runtime
    "watchdog.observers.read_directory_changes",
    "watchdog.observers.winapi",
    "watchdog.observers.polling",
    # Qt modules loaded indirectly
    "PySide6.QtSvg",
    "PySide6.QtNetwork",
]

# Large Qt modules CyberWitch never uses: keeps the download small.
excludes = [
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick",
    "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtQuick3D", "PySide6.QtQuickWidgets",
    "PySide6.Qt3DCore", "PySide6.Qt3DRender", "PySide6.Qt3DExtras", "PySide6.Qt3DInput",
    "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtGraphs",
    "PySide6.QtMultimedia", "PySide6.QtMultimediaWidgets", "PySide6.QtPdf",
    "PySide6.QtPdfWidgets", "PySide6.QtBluetooth", "PySide6.QtPositioning",
    "PySide6.QtLocation", "PySide6.QtSensors", "PySide6.QtSerialPort", "PySide6.QtSql",
    "PySide6.QtTest", "PySide6.QtDesigner", "PySide6.QtHelp", "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets", "PySide6.QtRemoteObjects", "PySide6.QtScxml",
    "PySide6.QtSpatialAudio", "PySide6.QtTextToSpeech", "PySide6.QtWebChannel",
    "PySide6.QtWebSockets", "PySide6.QtHttpServer", "PySide6.QtNfc",
    "tkinter", "unittest", "pydoc", "fitz", "pymupdf", "PIL",
]

a = Analysis(  # noqa: F821
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=excludes,
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821

exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="CyberWitch",
    icon=str(ROOT / "cyberwitch" / "assets" / "images" / "app_icon.ico"),
    version=str(ROOT / "packaging" / "version_info.txt"),
    console=False,          # windowed application, no black console window
    upx=False,              # UPX-compressed files are often flagged by antivirus software
    disable_windowed_traceback=False,
)

coll = COLLECT(  # noqa: F821
    exe,
    a.binaries,
    a.datas,
    upx=False,
    name="CyberWitch",
)
