"""Main window: sidebar navigation, animated page stack, background art, alert routing."""
from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QSize, Qt, QTimer
from PySide6.QtGui import (
    QColor, QIcon, QLinearGradient, QPainter, QPixmap, QRadialGradient,
)
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QFrame, QGraphicsOpacityEffect, QHBoxLayout, QLabel, QMainWindow,
    QPushButton, QStackedWidget, QVBoxLayout, QWidget,
)

from ..i18n import N_, _
from .. import config
from . import icons, theme
from .notifier import Notifier
from .pages.dashboard import DashboardPage
from .pages.files import FilesPage
from .pages.leaks import LeaksPage
from .pages.malware import MalwarePage
from .pages.notifications import NotificationsPage
from .pages.phishing import PhishingPage
from .pages.settings import SettingsPage
from .pages.website import WebsitePage
from .widgets import StatusDot, label

NAV = [
    ("dashboard", N_("Dashboard"), "home"),
    ("website", N_("Website Protection"), "globe"),
    ("files", N_("File Protection"), "folder"),
    ("phishing", N_("Phishing Detector"), "mail"),
    ("malware", N_("Anti-Malware"), "shield-bug"),
    ("leaks", N_("Fuites de données"), "database"),
    ("notifications", N_("Notifications"), "bell"),
    ("settings", N_("Paramètres"), "settings"),
]


class Backdrop(QWidget):
    """Window background: night gradient, violet glows and a faint castle silhouette."""

    def __init__(self):
        super().__init__()
        self._art = QPixmap(config.image("dashboard_bg.jpg"))
        self._cache: QPixmap | None = None

    def resizeEvent(self, e):
        self._cache = None
        super().resizeEvent(e)

    def paintEvent(self, _event):
        p = QPainter(self)
        if self._cache is None or self._cache.size() != self.size():
            px = QPixmap(self.size())
            px.fill(QColor(theme.BG))
            q = QPainter(px)
            q.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
            art = self._art.scaled(self.size(), Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                                   Qt.TransformationMode.SmoothTransformation)
            q.setOpacity(0.10)
            q.drawPixmap(self.width() - art.width(), self.height() - art.height(), art)
            q.setOpacity(1.0)
            fade = QLinearGradient(0, 0, 0, self.height())
            fade.setColorAt(0, QColor(10, 5, 16, 235))
            fade.setColorAt(0.55, QColor(10, 5, 16, 140))
            fade.setColorAt(1, QColor(10, 5, 16, 60))
            q.fillRect(px.rect(), fade)
            for cx, cy, rad, color, alpha in ((0.25, 0.0, 0.6, theme.PURPLE_DEEP, 60),
                                              (1.0, 0.35, 0.45, theme.PURPLE, 26),
                                              (0.55, 1.05, 0.5, theme.ORANGE, 16)):
                g = QRadialGradient(self.width() * cx, self.height() * cy,
                                    max(self.width(), self.height()) * rad)
                g.setColorAt(0, theme.qcolor(color, alpha))
                g.setColorAt(1, theme.qcolor(color, 0))
                q.fillRect(px.rect(), g)
            q.end()
            self._cache = px
        p.drawPixmap(0, 0, self._cache)


class NavButton(QPushButton):
    def __init__(self, text: str, icon_name: str):
        super().__init__(text)
        self.setObjectName("Nav")
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        ic = QIcon()
        ic.addPixmap(icons.pixmap(icon_name, theme.TEXT_DIM, 20), QIcon.Mode.Normal, QIcon.State.Off)
        ic.addPixmap(icons.pixmap(icon_name, theme.PURPLE_LIGHT, 20), QIcon.Mode.Normal,
                     QIcon.State.On)
        ic.addPixmap(icons.pixmap(icon_name, theme.TEXT, 20), QIcon.Mode.Active, QIcon.State.Off)
        self.setIcon(ic)
        self.setIconSize(QSize(20, 20))
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 10, 0)
        lay.addStretch(1)
        self.badge = QLabel()
        self.badge.setStyleSheet(
            f"background: {theme.ORANGE}; color: #1a0a00; border-radius: 9px; padding: 0 6px;"
            " font-size: 8pt; font-weight: 800; min-height: 18px;")
        self.badge.hide()
        lay.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignVCenter)

    def set_badge(self, n: int) -> None:
        self.badge.setText(str(n) if n < 100 else "99+")
        self.badge.setVisible(n > 0)


class MainWindow(QMainWindow):
    def __init__(self, core):
        super().__init__()
        self.core = core
        self.notifier = Notifier()
        self._quitting = False
        self._hint_shown = False
        self.setWindowTitle(f"{config.APP_NAME} — {config.TAGLINE}")
        self.setWindowIcon(QIcon(config.image("app_icon.ico")))
        self.resize(1360, 880)
        self.setMinimumSize(1120, 720)

        root = Backdrop()
        self.setCentralWidget(root)
        lay = QHBoxLayout(root)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(self._build_sidebar())

        self.stack = QStackedWidget()
        self.pages = {
            "dashboard": DashboardPage(core),
            "website": WebsitePage(core),
            "files": FilesPage(core),
            "phishing": PhishingPage(core),
            "malware": MalwarePage(core),
            "leaks": LeaksPage(core),
            "notifications": NotificationsPage(core, self.show_popup),
            "settings": SettingsPage(core),
        }
        for page in self.pages.values():
            self.stack.addWidget(page)
        self.pages["dashboard"].navigate.connect(self.open_page)
        lay.addWidget(self.stack, 1)

        core.notification_created.connect(self._on_notification)
        core.stats_changed.connect(self._refresh_side)
        core.protection_changed.connect(self._refresh_side)
        core.notification_created.connect(lambda _n: self._refresh_side())
        self._clock = QTimer(self)
        self._clock.setInterval(60_000)
        self._clock.timeout.connect(self._periodic)
        self._clock.start()
        self.open_page("dashboard", animate=False)
        self._refresh_side()

    # --------------------------------------------------------------- sidebar
    def _build_sidebar(self) -> QWidget:
        side = QFrame()
        side.setObjectName("Sidebar")
        side.setFixedWidth(262)
        side.setStyleSheet(
            "QFrame#Sidebar { background: qlineargradient(x1:0,y1:0,x2:0,y2:1,"
            " stop:0 rgba(14,7,24,0.97), stop:1 rgba(8,4,14,0.97));"
            f" border-right: 1px solid {theme.BORDER_SOFT}; }}")
        lay = QVBoxLayout(side)
        lay.setContentsMargins(16, 18, 16, 16)
        lay.setSpacing(4)
        logo = QLabel()
        banner = QPixmap(config.image("logo_banner.png"))
        logo.setPixmap(banner.scaledToWidth(228, Qt.TransformationMode.SmoothTransformation))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo.setToolTip(f"{config.APP_NAME} {config.VERSION}")
        lay.addWidget(logo)
        lay.addSpacing(14)
        lay.addWidget(label(_("PROTECTION"), "Kicker"))
        lay.addSpacing(4)
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav: dict[str, NavButton] = {}
        for key, text, icon_name in NAV:
            text = _(text)
            if key == "settings":
                lay.addStretch(1)
            b = NavButton(text, icon_name)
            b.clicked.connect(lambda _=False, k=key: self.open_page(k))
            self.nav_group.addButton(b)
            self.nav[key] = b
            lay.addWidget(b)
        lay.addSpacing(10)

        status = QFrame()
        status.setObjectName("SideStatus")
        status.setStyleSheet(
            f"QFrame#SideStatus {{ background: rgba(168,85,247,0.08); border: 1px solid"
            f" {theme.BORDER_SOFT}; border-radius: 12px; }}")
        sl = QHBoxLayout(status)
        sl.setContentsMargins(12, 10, 12, 10)
        sl.setSpacing(10)
        avatar = QLabel()
        avatar.setPixmap(QPixmap(config.image("witch_avatar.png")).scaled(
            40, 40, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        sl.addWidget(avatar)
        col = QVBoxLayout()
        col.setSpacing(1)
        top = QHBoxLayout()
        top.setSpacing(6)
        self.side_dot = StatusDot(theme.SAFE, 8)
        top.addWidget(self.side_dot)
        self.side_title = label("", "H3")
        top.addWidget(self.side_title, 1)
        col.addLayout(top)
        self.side_text = label("", "Dim")
        col.addWidget(self.side_text)
        sl.addLayout(col, 1)
        lay.addWidget(status)
        credit = label(_("Créé par {author}", author=config.AUTHOR), "Dim")
        credit.setAlignment(Qt.AlignmentFlag.AlignCenter)
        credit.setToolTip(f"{config.APP_NAME} {config.VERSION} · {config.COPYRIGHT}")
        lay.addSpacing(6)
        lay.addWidget(credit)
        return side

    def _refresh_side(self) -> None:
        state = self.core.protection_state()
        color = {"active": theme.SAFE, "danger": theme.DANGER, "paused": theme.TEXT_DIM}.get(
            state["level"], theme.WARNING)
        self.side_dot.set_color(color)
        self.side_title.setText(state["title"])
        name = (self.core.setting("user_name") or "").strip()
        self.side_text.setText(f"{name} · v{config.VERSION}" if name else f"v{config.VERSION}")
        self.nav["notifications"].set_badge(self.core.db.unread_count())

    def _periodic(self) -> None:
        if self.core.closed:
            return
        self._refresh_side()
        if self.core.setting("feed_auto"):
            self.core.update_feed_if_needed()
        self.core.run_async(self.core.run_leak_monitor, lambda *_: None)

    # ----------------------------------------------------------------- pages
    def open_page(self, key: str, animate: bool = True, scan_downloads: bool = False) -> None:
        page = self.pages[key]
        self.nav[key].setChecked(True)
        if self.stack.currentWidget() is not page:
            self.stack.setCurrentWidget(page)
            if animate:
                effect = QGraphicsOpacityEffect(page)
                page.setGraphicsEffect(effect)
                anim = QPropertyAnimation(effect, b"opacity", page)
                anim.setDuration(220)
                anim.setStartValue(0.0)
                anim.setEndValue(1.0)
                anim.setEasingCurve(QEasingCurve.Type.OutCubic)
                anim.finished.connect(lambda p=page: p.setGraphicsEffect(None))
                anim.start()
        page.on_show()
        if key == "notifications":
            QTimer.singleShot(1500, self._mark_seen)
        if scan_downloads:
            self.bring_to_front()
            self.pages["malware"].scan_folder(None)

    def _mark_seen(self) -> None:
        if self.stack.currentWidget() is self.pages["notifications"] and self.isVisible():
            self.core.db.mark_all_read()
            self._refresh_side()

    # ------------------------------------------------------------ alerts
    def show_popup(self, payload: dict, actions=None) -> None:
        self.notifier.show(payload, actions or [], int(self.core.setting("popup_seconds") or 10),
                           sound=bool(self.core.setting("sound")))

    def _on_notification(self, n: dict) -> None:
        if not n.get("popup") or not self.core.setting("popups"):
            return
        if n["level"] == "info":
            return
        actions = []
        cat, ref = n.get("category"), n.get("ref_id")
        if cat == "malware" and n["ref_table"] == "file_scans" and ref and n["level"] == "danger":
            actions.append((_("Mettre en quarantaine"), "Danger",
                            lambda r=ref: self._quarantine_from_popup(r)))
            actions.append((_("Voir les détails"), "Ghost", lambda r=ref: self._show_scan(r)))
        elif cat == "malware" and ref:
            actions.append((_("Voir les détails"), "Ghost", lambda r=ref: self._show_scan(r)))
        elif cat == "website":
            actions.append((_("Voir les détails"), "Ghost", lambda: self.open_page("website")))
        elif cat == "leak":
            actions.append((_("Voir les recommandations"), "Orange", lambda: self.open_page("leaks")))
        elif cat == "phishing":
            actions.append((_("Voir les détails"), "Ghost", lambda: self.open_page("phishing")))
        self.show_popup(n, actions)

    def _quarantine_from_popup(self, scan_id: int) -> None:
        try:
            self.core.quarantine_scan(scan_id)
        except Exception as exc:
            self.show_popup({"level": "warning", "title": _("The spell failed…"),
                             "message": _("Quarantaine impossible : {error}", error=exc)})

    def _show_scan(self, scan_id: int) -> None:
        self.bring_to_front()
        self.open_page("files")
        page: FilesPage = self.pages["files"]
        r = self.core.db.get_file_scan(scan_id)
        if r:
            page.show_result({"id": r["id"], "path": r["path"], "verdict": r["verdict"],
                              "score": r["score"], "findings": r["findings"],
                              "sources": r["sources"],
                              "extra": {"name": r["name"], "size": r["size"],
                                        "sha256": r["sha256"], "type": r["file_type"]}})

    # ------------------------------------------------------------ lifecycle
    def bring_to_front(self) -> None:
        if self.isMinimized():
            self.showNormal()
        self.show()
        self.raise_()
        self.activateWindow()
        self.pages[self.current_key()].on_show()

    def current_key(self) -> str:
        for k, p in self.pages.items():
            if p is self.stack.currentWidget():
                return k
        return "dashboard"

    def closeEvent(self, event) -> None:
        if self._quitting:
            event.accept()
            return
        event.ignore()
        self.hide()
        if not self._hint_shown:
            self._hint_shown = True
            self.show_popup({"level": "protected", "title": _("The witch keeps watching!"),
                             "message": _("CyberWitch continue de vous protéger en arrière-plan."
                                        " Cliquez sur la citrouille près de l'horloge pour la"
                                        " rouvrir.")})

    def discard(self) -> None:
        """Close and delete this window (replaced after a language change)."""
        self._quitting = True
        self._clock.stop()
        self.hide()
        self.deleteLater()

    def quit_app(self) -> None:
        self._quitting = True
        self._clock.stop()
        self.close()
        QApplication.instance().quit()
