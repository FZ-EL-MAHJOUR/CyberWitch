"""Feature 1 — Dashboard (home page shown first)."""
from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from ...i18n import _
from ... import config
from .. import theme
from ..widgets import (
    ActivityChart, Card, CardHeader, EmptyState, IconTile, NotificationRow, Page, StatCard,
    StatusDot, button, clear_layout, label, time_ago,
)

STATUS_STYLE = {
    "active": (theme.SAFE, "shield-check"),
    "partial": (theme.WARNING, "shield"),
    "danger": (theme.DANGER, "alert"),
    "paused": (theme.TEXT_DIM, "pause"),
}


class DashboardHero(QFrame):
    """Full-width haunted castle artwork with the welcome and protection status cards."""

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(300)
        self.setMaximumHeight(300)
        self._src = QPixmap(config.image("dashboard_bg.jpg"))
        self._cache: QPixmap | None = None

        lay = QHBoxLayout(self)
        lay.setContentsMargins(30, 28, 30, 28)
        col = QVBoxLayout()
        col.setSpacing(14)

        welcome = QFrame()
        welcome.setObjectName("Glass")
        welcome.setStyleSheet(
            "QFrame#Glass { background: rgba(14, 7, 24, 0.78); border: 1px solid rgba(192,132,252,0.45);"
            " border-radius: 16px; }")
        wl = QHBoxLayout(welcome)
        wl.setContentsMargins(16, 14, 22, 14)
        wl.setSpacing(14)
        avatar = QLabel()
        avatar.setPixmap(QPixmap(config.image("witch_avatar.png")).scaled(
            58, 58, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        wl.addWidget(avatar)
        wc = QVBoxLayout()
        wc.setSpacing(2)
        self.greeting = QLabel()
        self.greeting.setFont(theme.serif(17))
        wc.addWidget(self.greeting)
        wc.addWidget(label(_("Votre sécurité est notre priorité."), "Muted"))
        wl.addLayout(wc)
        col.addWidget(welcome, 0, Qt.AlignmentFlag.AlignLeft)

        self.status = QFrame()
        self.status.setObjectName("Status")
        sl = QHBoxLayout(self.status)
        sl.setContentsMargins(14, 12, 20, 12)
        sl.setSpacing(12)
        self.status_icon = IconTile("shield-check", theme.SAFE, 44)
        sl.addWidget(self.status_icon)
        sc = QVBoxLayout()
        sc.setSpacing(1)
        self.status_title = QLabel()
        self.status_title.setFont(theme.sans(11.5, QFont.Weight.Bold))
        sc.addWidget(self.status_title)
        self.status_text = label("", "Muted")
        sc.addWidget(self.status_text)
        sl.addLayout(sc)
        col.addWidget(self.status, 0, Qt.AlignmentFlag.AlignLeft)

        self.actions = QHBoxLayout()
        self.actions.setSpacing(10)
        col.addLayout(self.actions)
        col.addStretch(1)
        lay.addLayout(col)
        lay.addStretch(1)

    def set_status(self, level: str, title: str, text: str) -> None:
        color, icon_name = STATUS_STYLE.get(level, STATUS_STYLE["partial"])
        self.status.setStyleSheet(
            f"QFrame#Status {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:0,"
            f" stop:0 {theme.qcolor(color, 60).name(QColor.NameFormat.HexArgb)},"
            f" stop:1 rgba(14,7,24,0.82)); border: 1px solid {color}; border-radius: 14px; }}")
        self.status_icon.set_icon(icon_name, color)
        self.status_title.setText(title)
        self.status_title.setStyleSheet(f"color: {color};")
        self.status_text.setText(text)

    def resizeEvent(self, e):
        self._cache = None
        super().resizeEvent(e)

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        r = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        path = QPainterPath()
        path.addRoundedRect(r, 20, 20)
        p.setClipPath(path)
        if self._cache is None or self._cache.size() != self.size():
            scaled = self._src.scaled(self.size(), Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                                      Qt.TransformationMode.SmoothTransformation)
            # keep the castle & moon (upper part) in view
            x = (scaled.width() - self.width()) // 2
            y = int((scaled.height() - self.height()) * 0.28)
            self._cache = scaled.copy(x, y, self.width(), self.height())
        p.drawPixmap(0, 0, self._cache)
        shade = QLinearGradient(0, 0, self.width(), 0)
        shade.setColorAt(0, QColor(8, 4, 14, 215))
        shade.setColorAt(0.45, QColor(8, 4, 14, 120))
        shade.setColorAt(1, QColor(8, 4, 14, 10))
        p.fillRect(self.rect(), shade)
        bottom = QLinearGradient(0, self.height() * 0.6, 0, self.height())
        bottom.setColorAt(0, QColor(10, 5, 16, 0))
        bottom.setColorAt(1, QColor(10, 5, 16, 170))
        p.fillRect(self.rect(), bottom)
        p.setClipping(False)
        p.setPen(QPen(theme.qcolor(theme.PURPLE, 110), 1))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(r, 20, 20)


class ModuleRow(QWidget):
    def __init__(self, icon_name: str, title: str):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 4, 0, 4)
        lay.setSpacing(12)
        lay.addWidget(IconTile(icon_name, theme.PURPLE, 34))
        col = QVBoxLayout()
        col.setSpacing(0)
        col.addWidget(label(title, "H3"))
        self.detail = label("", "Dim", wrap=True)
        col.addWidget(self.detail)
        lay.addLayout(col, 1)
        self.dot = StatusDot()
        lay.addWidget(self.dot)
        self.state = label("", "Muted")
        self.state.setMinimumWidth(78)
        lay.addWidget(self.state)

    def set(self, ok: bool, state: str, detail: str, warn: bool = False) -> None:
        color = theme.SAFE if ok else (theme.WARNING if warn else theme.TEXT_DIM)
        self.dot.set_color(color)
        self.state.setText(state)
        self.state.setStyleSheet(f"color: {color}; font-weight: 600;")
        self.detail.setText(detail)


class DashboardPage(Page):
    navigate = Signal(str)

    def __init__(self, core):
        super().__init__()
        self.core = core
        self.hero = DashboardHero()
        self.hero.actions.addWidget(button(_("Vérifier un site"), "Primary", "globe",
                                           on_click=lambda: self.navigate.emit("website")))
        self.hero.actions.addWidget(button(_("Analyser un fichier"), "Ghost", "file", theme.TEXT,
                                           on_click=lambda: self.navigate.emit("files")))
        self.hero.actions.addWidget(button(_("Analyser un message"), "Ghost", "mail", theme.TEXT,
                                           on_click=lambda: self.navigate.emit("phishing")))
        self.content.addWidget(self.hero)

        stats = QGridLayout()
        stats.setSpacing(16)
        self.s_threats = StatCard("alert", theme.DANGER, _("Menaces détectées"))
        self.s_files = StatCard("file", theme.PURPLE, _("Fichiers analysés"))
        self.s_sites = StatCard("globe", theme.ORANGE, _("Sites suspects"))
        self.s_quarantine = StatCard("lock", theme.SAFE, _("En quarantaine"))
        for i, w in enumerate((self.s_threats, self.s_files, self.s_sites, self.s_quarantine)):
            stats.addWidget(w, 0, i)
        self.content.addLayout(stats)

        mid = QHBoxLayout()
        mid.setSpacing(16)
        self.notif_card = Card()
        see_all = button(_("Voir tout  →"), "LinkButton",
                         on_click=lambda: self.navigate.emit("notifications"))
        self.notif_card.body.addWidget(CardHeader(_("Dernières notifications"),
                                                  _("Alertes récentes de la sorcière gardienne"),
                                                  "bell", theme.PURPLE_LIGHT, see_all))
        self.notif_list = QVBoxLayout()
        self.notif_list.setSpacing(8)
        self.notif_card.body.addLayout(self.notif_list)
        self.notif_card.body.addStretch(1)
        mid.addWidget(self.notif_card, 5)

        chart_card = Card()
        legend = QHBoxLayout()
        legend.setSpacing(14)
        for text, color in ((_("Analyses"), theme.PURPLE), (_("Menaces"), theme.ORANGE)):
            dot = StatusDot(color, 8)
            legend.addWidget(dot)
            legend.addWidget(label(text, "Dim"))
        legend_w = QWidget()
        legend_w.setLayout(legend)
        chart_card.body.addWidget(CardHeader(_("Activité de protection"), _("7 derniers jours"),
                                             "chart", theme.ORANGE, legend_w))
        self.chart = ActivityChart()
        chart_card.body.addWidget(self.chart, 1)
        self.chart_note = label("", "Dim", wrap=True)
        chart_card.body.addWidget(self.chart_note)
        mid.addWidget(chart_card, 4)
        self.content.addLayout(mid)

        modules = Card()
        modules.body.addWidget(CardHeader(_("Modules de protection"),
                                          _("Ce qui veille sur vous en ce moment"), "shield",
                                          theme.PURPLE_LIGHT))
        grid = QGridLayout()
        grid.setHorizontalSpacing(30)
        grid.setVerticalSpacing(4)
        self.m_watch = ModuleRow("folder", _("Gardien des téléchargements"))
        self.m_ext = ModuleRow("plug", _("Extension navigateur"))
        self.m_feed = ModuleRow("database", _("Base de sites de phishing"))
        self.m_av = ModuleRow("shield-bug", _("Moteur antivirus Microsoft Defender"))
        grid.addWidget(self.m_watch, 0, 0)
        grid.addWidget(self.m_ext, 0, 1)
        grid.addWidget(self.m_feed, 1, 0)
        grid.addWidget(self.m_av, 1, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        modules.body.addLayout(grid)
        self.content.addWidget(modules)
        self.content.addStretch(1)

        core.stats_changed.connect(self.refresh)
        core.notification_created.connect(lambda _n: self.refresh())
        core.protection_changed.connect(self.refresh)
        core.feed_updated.connect(lambda _m: self.refresh())
        self.refresh()

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        state = self.core.protection_state()
        st = state["stats"]
        name = (self.core.setting("user_name") or "").strip()
        hour = datetime.now().hour
        hello = _("Bonsoir") if hour >= 18 or hour < 5 else _("Bonjour")
        self.hero.greeting.setText(
            _("{hello}, {name} — Bienvenue sur CyberWitch !", hello=hello, name=name) if name
            else _("{hello} — Bienvenue sur CyberWitch !", hello=hello))
        self.hero.set_status(state["level"], state["title"], state["text"])

        self.s_threats.set(st["threats"], _("{n} à traiter", n=st["unresolved_dangers"])
                           if st["unresolved_dangers"] else "")
        self.s_files.set(st["files_scanned"])
        ext_checked = self.core.setting("extension_checked") or 0
        self.s_sites.set(st["suspicious_sites"],
                         _("{n} pages vérifiées", n=st["urls_checked"] + ext_checked))
        self.s_quarantine.set(st["quarantined"])

        clear_layout(self.notif_list)
        notes = self.core.db.notifications(limit=5)
        if not notes:
            self.notif_list.addWidget(EmptyState(
                "bell", _("Aucune alerte pour l'instant"),
                _("Les détections des modules de protection apparaîtront ici.")))
        for n in notes:
            self.notif_list.addWidget(NotificationRow(n, compact=True))

        activity = self.core.db.daily_activity(7)
        self.chart.set_data(activity)
        total = sum(d["analysed"] for d in activity)
        threats = sum(d["threats"] for d in activity)
        self.chart_note.setText(
            _("{total} analyse(s) enregistrée(s) cette semaine, dont {threats} menace(s).",
              total=total, threats=threats)
            if total else _("Aucune analyse cette semaine : lancez une vérification pour commencer."))

        m = state["modules"]
        folders = self.core.watcher.folders
        self.m_watch.set(m["watcher"] and not self.core.paused,
                         _("Pause") if self.core.paused else (_("Actif") if m["watcher"] else _("Inactif")),
                         ", ".join(str(f) for f in folders) if folders
                         else _("Aucun dossier autorisé"))
        last = self.core.setting("extension_last_seen")
        if not m["api"]:
            self.m_ext.set(False, _("Erreur"), _("Service local indisponible : {error}", error=self.core.api.error),
                           warn=True)
        else:
            self.m_ext.set(m["extension"], _("Connectée") if m["extension"] else _("En attente"),
                           _("Dernier contact : {when}", when=time_ago(last)) if last
                           else _("Installez l'extension (page Website Protection)"),
                           warn=not m["extension"])
        upd = self.core.feed.updated_at
        self.m_feed.set(m["feed"], _("À jour") if m["feed"] else _("Vide"),
                        _("{n} URL actives · mise à jour {when}", n=self.core.feed.size, when=time_ago(upd))
                        if m["feed"] else _("Téléchargement au prochain accès Internet"),
                        warn=not m["feed"])
        self.m_av.set(m["defender"], _("Disponible") if m["defender"] else _("Désactivé"),
                      _("Analyse locale de chaque fichier, sans envoi en ligne") if m["defender"]
                      else _("Activez-le dans les paramètres si disponible"))
