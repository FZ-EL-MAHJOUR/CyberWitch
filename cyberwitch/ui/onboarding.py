"""First-launch welcome: name and explicit consent for folder monitoring."""
from __future__ import annotations

import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPixmap
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget,
)

from ..i18n import _
from .. import config, i18n
from . import theme
from .widgets import button, label


class _Art(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedWidth(400)
        self._src = QPixmap(config.image("app_icon.png"))

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        scaled = self._src.scaled(self.size(), Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                                  Qt.TransformationMode.SmoothTransformation)
        x = (scaled.width() - self.width()) // 2
        y = (scaled.height() - self.height()) // 2
        p.drawPixmap(0, 0, scaled, x, y, self.width(), self.height())
        g = QLinearGradient(self.width() * 0.7, 0, self.width(), 0)
        g.setColorAt(0, QColor(10, 5, 16, 0))
        g.setColorAt(1, QColor(10, 5, 16, 255))
        p.fillRect(self.rect(), g)


class OnboardingDialog(QDialog):
    LANGUAGE_CHANGED = 2  # exec() result: re-create the dialog in the new language

    def __init__(self, core):
        super().__init__()
        self.core = core
        self.setWindowTitle(_("Bienvenue dans CyberWitch"))
        self.setFixedSize(960, 560)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(_Art())
        form = QVBoxLayout()
        form.setContentsMargins(36, 40, 44, 34)
        form.setSpacing(12)
        top = QHBoxLayout()
        top.addWidget(label(_("YOU BROWSE. WE PROTECT."), "Kicker"))
        top.addStretch(1)
        self.lang = QComboBox()
        for code, name in i18n.LANGUAGES.items():
            self.lang.addItem(name, code)
        self.lang.setCurrentIndex(max(0, self.lang.findData(i18n.language())))
        self.lang.setToolTip("Language / Langue")
        self.lang.currentIndexChanged.connect(self._change_language)
        top.addWidget(self.lang)
        form.addLayout(top)
        t = label(_("Bienvenue, voyageur du web"))
        t.setFont(theme.serif(23))
        form.addWidget(t)
        form.addWidget(label(_("CyberWitch est votre sorcière gardienne : elle détecte les menaces"
                             " invisibles du monde numérique, vous avertit et vous explique comment"
                             " vous protéger."), "Muted", wrap=True))
        form.addSpacing(8)
        form.addWidget(label(_("Comment vous appeler ?"), "H3"))
        self.name = QLineEdit()
        self.name.setPlaceholderText(_("Votre prénom"))
        self.name.setText(core.setting("user_name") or "")
        self.name.setMinimumHeight(42)
        form.addWidget(self.name)
        form.addSpacing(6)
        downloads = config.default_downloads_dir()
        self.watch = QCheckBox(_("Autoriser la surveillance de mon dossier Téléchargements\n({folder})",
                                 folder=downloads))
        self.watch.setChecked(True)
        form.addWidget(self.watch)
        self.autostart = QCheckBox(_("Lancer CyberWitch avec Windows (protection en arrière-plan)"))
        self.autostart.setChecked(sys.platform == "win32")
        self.autostart.setEnabled(sys.platform == "win32")
        form.addWidget(self.autostart)
        form.addWidget(label(_("Vous pourrez modifier ces choix à tout moment dans les Paramètres."
                             " CyberWitch ne surveille aucun autre dossier et ne vous demandera"
                             " jamais de mot de passe."), "Dim", wrap=True))
        form.addStretch(1)
        form.addWidget(label(_("Créé par {author}", author=config.AUTHOR), "Kicker"))
        row = QHBoxLayout()
        row.addStretch(1)
        go = button(_("Activer la protection"), "Orange", "shield-check", "#1a0a00",
                    on_click=self.finish)
        go.setMinimumHeight(46)
        go.setDefault(True)
        row.addWidget(go)
        form.addLayout(row)
        lay.addLayout(form, 1)
        self.name.returnPressed.connect(self.finish)

    def _change_language(self) -> None:
        self.core.set_setting("user_name", self.name.text().strip()[:40])
        self.core.set_setting("language", self.lang.currentData())
        self.done(self.LANGUAGE_CHANGED)

    def finish(self) -> None:
        self.core.set_setting("user_name", self.name.text().strip()[:40])
        self.core.set_setting("watch_folders", [str(config.default_downloads_dir())])
        self.core.set_setting("watch_enabled", self.watch.isChecked())
        if self.autostart.isEnabled():
            try:
                self.core.set_autostart(self.autostart.isChecked())
            except OSError:
                pass
        self.core.set_setting("onboarded", True)
        self.accept()
