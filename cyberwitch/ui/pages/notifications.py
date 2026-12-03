"""Feature 7 — Security Notifications."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QButtonGroup, QFrame, QHBoxLayout, QVBoxLayout

from ...i18n import N_, _
from .. import theme
from ..widgets import (
    Card, CardHeader, EmptyState, HeroBanner, IconTile, NotificationRow, Page, Pill, button,
    clear_layout, label,
)
from .common import confirm

PREVIEWS = [
    ("danger", N_("A haunted website detected!"),
     N_("Ce site présente des signes de phishing. Évite de communiquer tes informations personnelles.")),
    ("warning", N_("A monster is hiding!"),
     N_("Un fichier présente des caractéristiques suspectes. Une vérification supplémentaire est"
     " nécessaire.")),
    ("protected", N_("The threat has been defeated!"),
     N_("Une menace a été identifiée et les recommandations de protection ont été affichées.")),
]
FILTERS = [(N_("Toutes"), None), ("Danger", "danger"), ("Warning", "warning"),
           ("Protected", "protected"), ("Info", "info")]


class PreviewCard(QFrame):
    """Static sample of each alert style, as on the design board."""

    def __init__(self, level: str, title: str, text: str, on_test):
        super().__init__()
        color = theme.level_color(level)
        self.setObjectName("Preview")
        self.setStyleSheet(
            f"QFrame#Preview {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:1,"
            f" stop:0 {theme.qcolor(color, 40).name(theme.QColor.NameFormat.HexArgb)},"
            f" stop:1 rgba(16,8,26,0.94)); border: 1px solid {color}; border-radius: 14px; }}")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(8)
        head = QHBoxLayout()
        head.addWidget(IconTile("alert" if level != "protected" else "check-circle", color, 34))
        t = label(title, wrap=True)
        t.setFont(theme.serif(12.5))
        t.setStyleSheet(f"color: {color};")
        head.addWidget(t, 1)
        lay.addLayout(head)
        lay.addWidget(label(text, "Muted", wrap=True))
        foot = QHBoxLayout()
        foot.addWidget(Pill(theme.LEVEL_LABELS[level], level))
        foot.addStretch(1)
        foot.addWidget(button(_("Aperçu"), "LinkButton", on_click=lambda: on_test(level, title, text)))
        lay.addLayout(foot)


class NotificationsPage(Page):
    def __init__(self, core, show_popup):
        super().__init__()
        self.core = core
        self.show_popup = show_popup
        self.filter: str | None = None
        self.content.addWidget(HeroBanner(
            _("Security Notifications"), _("Alertes et recommandations en temps réel, même quand la"
            " fenêtre de CyberWitch est fermée."), "hero_notifications.png", "bell",
            _("Fonctionnalité 7"), accent=theme.PURPLE))

        styles = Card()
        styles.body.addWidget(CardHeader(_("Les trois niveaux d'alerte"),
                                         _("Chaque détection déclenche une alerte d'Halloween"
                                         " adaptée à sa gravité."), "wand", theme.ORANGE))
        row = QHBoxLayout()
        row.setSpacing(14)
        for level, title, text in PREVIEWS:
            row.addWidget(PreviewCard(level, _(title), _(text), self._preview))
        styles.body.addLayout(row)
        self.content.addWidget(styles)

        feed = Card()
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addWidget(button(_("Tout marquer comme lu"), "Ghost", "check-circle", theme.TEXT,
                                 on_click=self.mark_read))
        actions.addWidget(button(_("Effacer"), "Ghost", "trash", theme.TEXT, on_click=self.clear))
        w = QFrame()
        w.setLayout(actions)
        feed.body.addWidget(CardHeader(_("Historique des alertes"), "", "bell", right=w))
        seg = QHBoxLayout()
        seg.setSpacing(8)
        self.group = QButtonGroup(self)
        for i, (text, lvl) in enumerate(FILTERS):
            text = _(text)
            b = button(text, "Segment")
            b.setCheckable(True)
            b.setChecked(i == 0)
            b.clicked.connect(lambda _=False, v=lvl: self.set_filter(v))
            self.group.addButton(b)
            seg.addWidget(b)
        seg.addStretch(1)
        self.count = label("", "Dim")
        seg.addWidget(self.count)
        feed.body.addLayout(seg)
        self.list = QVBoxLayout()
        self.list.setSpacing(8)
        feed.body.addLayout(self.list)
        self.content.addWidget(feed)
        self.content.addStretch(1)
        core.notification_created.connect(lambda _n: self.reload())
        self.reload()

    def on_show(self) -> None:
        self.reload()

    def _preview(self, level: str, title: str, text: str) -> None:
        self.show_popup({"level": level, "title": title,
                         "message": text + _(" (aperçu)"), "category": "preview"})

    def set_filter(self, level: str | None) -> None:
        self.filter = level
        self.reload()

    def reload(self) -> None:
        clear_layout(self.list)
        items = self.core.db.notifications(limit=200, level=self.filter)
        unread = self.core.db.unread_count()
        self.count.setText(_("{n} alerte(s) · {unread} non lue(s)", n=len(items), unread=unread))
        if not items:
            self.list.addWidget(EmptyState("bell", _("Aucune alerte"),
                                           _("La sorcière veille : rien à signaler pour ce filtre.")))
        for n in items:
            self.list.addWidget(NotificationRow(n))

    def mark_read(self) -> None:
        self.core.db.mark_all_read()
        self.core.stats_changed.emit()
        self.reload()

    def clear(self) -> None:
        if confirm(self, _("Effacer les alertes"), _("Effacer tout l'historique des alertes ?"),
                   _("Effacer")):
            self.core.db.clear_notifications()
            self.core.stats_changed.emit()
            self.reload()
