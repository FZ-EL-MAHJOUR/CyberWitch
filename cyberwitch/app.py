"""Application bootstrap: logging, single instance, tray, first-run welcome."""
from __future__ import annotations

import argparse
import logging
import sys
from logging.handlers import RotatingFileHandler

from PySide6.QtCore import QObject, Qt, QTimer, Slot
from PySide6.QtGui import QIcon
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QApplication, QDialog

from . import config

INSTANCE_KEY = "CyberWitch-Guardian-Instance"


def setup_logging() -> None:
    config.ensure_dirs()
    handler = RotatingFileHandler(config.LOG_PATH, maxBytes=1_000_000, backupCount=2,
                                  encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(handler)

    # A windowed .exe has no console: keep any stray output and every unexpected error
    # in the log file instead of losing it (or crashing on a missing stderr).
    if sys.stdout is None or sys.stderr is None:
        stream = open(config.DATA_DIR / "console.log", "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        sys.stdout = sys.stdout or stream
        sys.stderr = sys.stderr or stream

    def log_unhandled(exc_type, exc, tb):
        logging.getLogger("cyberwitch").error("Unhandled error", exc_info=(exc_type, exc, tb))

    sys.excepthook = log_unhandled


def _already_running() -> bool:
    """Ask a running instance to show itself. True if one answered."""
    sock = QLocalSocket()
    sock.connectToServer(INSTANCE_KEY)
    if sock.waitForConnected(400):
        sock.write(b"show")
        sock.flush()
        sock.waitForBytesWritten(400)
        sock.disconnectFromServer()
        return True
    return False


class UiController(QObject):
    """Owns the main window and the tray; rebuilds both when the language changes."""

    UI_SIGNALS = ("notification_created", "stats_changed", "protection_changed",
                  "history_changed", "feed_updated", "folder_scan_progress")

    def __init__(self, core, show_tray: bool = True):
        super().__init__()
        from .ui.main_window import MainWindow
        from .ui.tray import Tray

        self._main_window_cls = MainWindow
        self.core = core
        self.window = MainWindow(core)
        self.tray = Tray(core, self.window)
        if show_tray:
            self.tray.show()
        core.language_changed.connect(self._schedule_rebuild)

    @Slot(str)
    def _schedule_rebuild(self, _lang: str) -> None:
        # deferred: the change is triggered from a widget of the window being replaced
        QTimer.singleShot(0, self.rebuild)

    def rebuild(self) -> None:
        """Re-create the window and tray menu in the newly selected language."""
        old = self.window
        page = old.current_key()
        geometry = old.saveGeometry()
        visible = old.isVisible()
        for name in self.UI_SIGNALS:  # only the interface listens to these signals
            try:
                getattr(self.core, name).disconnect()
            except (RuntimeError, TypeError):
                pass
        window = self._main_window_cls(self.core)
        window.restoreGeometry(geometry)
        window.open_page(page, animate=False)
        self.window = window
        self.tray.attach(window)
        if visible:
            window.show()
        old.discard()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberwitch")
    parser.add_argument("--background", action="store_true",
                        help="start hidden in the system tray (used at Windows start-up)")
    args = parser.parse_args(argv)

    if sys.platform == "win32":
        try:  # own taskbar identity (shows the CyberWitch icon instead of Python's)
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(config.APP_ID)
        except (AttributeError, OSError):
            pass

    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv[:1])
    app.setApplicationName(config.APP_NAME)
    app.setApplicationVersion(config.VERSION)
    app.setQuitOnLastWindowClosed(False)  # keep protecting from the tray

    if _already_running():
        return 0

    setup_logging()
    log = logging.getLogger("cyberwitch")
    log.info("Starting CyberWitch %s", config.VERSION)

    from .core import Core
    from .ui import theme
    from .ui.onboarding import OnboardingDialog

    app.setWindowIcon(QIcon(config.image("app_icon.ico")))
    app.setFont(theme.sans(10))
    app.setStyleSheet(theme.stylesheet())

    core = Core()
    if not core.setting("onboarded"):
        while True:  # the dialog asks to be re-created when the user switches language
            dlg = OnboardingDialog(core)
            dlg.setWindowIcon(QIcon(config.image("app_icon.ico")))
            result = dlg.exec()
            if result != OnboardingDialog.LANGUAGE_CHANGED:
                break
        if result != QDialog.DialogCode.Accepted:
            core.set_setting("onboarded", True)  # closed: keep safe defaults
        args.background = False

    ui = UiController(core)

    server = QLocalServer()
    QLocalServer.removeServer(INSTANCE_KEY)
    server.listen(INSTANCE_KEY)

    def on_connection():
        conn = server.nextPendingConnection()
        if conn:
            conn.waitForReadyRead(300)
            conn.readAll()
            conn.disconnectFromServer()
        ui.window.bring_to_front()

    server.newConnection.connect(on_connection)

    if not args.background:
        ui.window.show()

    def shutdown():
        log.info("Stopping CyberWitch")
        ui.tray.hide()
        core.shutdown()

    app.aboutToQuit.connect(shutdown)
    return app.exec()
