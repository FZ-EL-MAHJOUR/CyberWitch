"""System-tray pumpkin: keeps CyberWitch alive in the background."""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import QMenu, QSystemTrayIcon

from ..i18n import _
from .. import config
from . import icons, theme


def pumpkin_icon(alert: bool = False, paused: bool = False) -> QIcon:
    base = QPixmap(config.image("pumpkin.png"))
    ic = QIcon()
    for size in (16, 20, 24, 32, 48, 64):
        px = base.scaled(size, size, Qt.AspectRatioMode.KeepAspectRatio,
                         Qt.TransformationMode.SmoothTransformation)
        if alert or paused:
            p = QPainter(px)
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            d = max(7, size * 0.42)
            r = QRectF(size - d, 0, d, d)
            p.setPen(QColor("#1a0a00"))
            p.setBrush(QColor(theme.DANGER if alert else "#9a8bb3"))
            p.drawEllipse(r)
            p.end()
        ic.addPixmap(px)
    return ic


class Tray(QSystemTrayIcon):
    def __init__(self, core, window):
        super().__init__(pumpkin_icon())
        self.core = core
        self.window = window
        self.menu: QMenu | None = None
        self.activated.connect(self._activated)
        self.attach(window)

    def attach(self, window) -> None:
        """(Re)build the menu for *window* (also used after a language change)."""
        self.window = window
        old = self.menu
        menu = QMenu()
        self.menu = menu
        self.a_open = QAction(icons.icon("home", theme.PURPLE_LIGHT, 16),
                              _("Ouvrir CyberWitch"), menu)
        self.a_open.triggered.connect(self._open)
        menu.addAction(self.a_open)
        menu.addSeparator()
        self.a_scan = QAction(icons.icon("radar", theme.PURPLE_LIGHT, 16),
                              _("Scanner mes Téléchargements"), menu)
        self.a_scan.triggered.connect(self._scan_downloads)
        menu.addAction(self.a_scan)
        self.a_url = QAction(icons.icon("globe", theme.PURPLE_LIGHT, 16),
                             _("Vérifier un site…"), menu)
        self.a_url.triggered.connect(self._check_site)
        menu.addAction(self.a_url)
        menu.addSeparator()
        self.a_pause = QAction(menu)
        self.a_pause.triggered.connect(self.toggle_pause)
        menu.addAction(self.a_pause)
        menu.addSeparator()
        self.a_quit = QAction(icons.icon("x-circle", theme.TEXT_MUTED, 16),
                              _("Quitter CyberWitch"), menu)
        self.a_quit.triggered.connect(self._quit)
        menu.addAction(self.a_quit)
        self.setContextMenu(menu)
        if old is not None:
            old.deleteLater()
        self.core.protection_changed.connect(self.refresh)
        self.core.stats_changed.connect(self.refresh)
        self.core.notification_created.connect(self._on_notification)
        self.refresh()

    def _open(self) -> None:
        self.window.bring_to_front()

    def _scan_downloads(self) -> None:
        self.window.open_page("malware", scan_downloads=True)

    def _check_site(self) -> None:
        self.window.bring_to_front()
        self.window.open_page("website")

    def _quit(self) -> None:
        self.window.quit_app()

    def _on_notification(self, _payload: dict) -> None:
        self.refresh()

    def _activated(self, reason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger,
                      QSystemTrayIcon.ActivationReason.DoubleClick):
            self.window.bring_to_front()

    def toggle_pause(self) -> None:
        if self.core.paused:
            self.core.resume()
        else:
            self.core.pause(3600)
        self.refresh()

    def refresh(self) -> None:
        state = self.core.protection_state()
        paused = self.core.paused
        alert = state["level"] == "danger"
        self.setIcon(pumpkin_icon(alert=alert, paused=paused))
        self.setToolTip(f"CyberWitch — {state['title']}\n{config.TAGLINE}")
        if paused:
            self.a_pause.setText(_("Reprendre la protection"))
            self.a_pause.setIcon(icons.icon("play", theme.SAFE, 16))
        else:
            self.a_pause.setText(_("Mettre en pause 1 heure"))
            self.a_pause.setIcon(icons.icon("pause", theme.WARNING, 16))
