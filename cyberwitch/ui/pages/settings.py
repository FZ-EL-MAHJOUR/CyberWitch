"""Settings: profile, protection, notifications, startup, API keys, privacy."""
from __future__ import annotations

import os
import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QGridLayout, QHBoxLayout, QLineEdit, QSpinBox, QWidget

from ...i18n import N_, _
from ... import config, i18n
from ...core import API_KEYS
from ...engines.file_scanner import find_defender
from .. import theme
from ..widgets import (
    Card, CardHeader, HeroBanner, Page, Pill, ToggleSwitch, button, label, time_ago,
)
from .common import confirm, info

KEY_HELP = {
    "gsb": N_("Gratuit · console.cloud.google.com → API « Safe Browsing »"),
    "vt": N_("Gratuit (4 requêtes/min) · virustotal.com → profil → API key"),
    "abusech": N_("Gratuit · auth.abuse.ch (URLhaus + MalwareBazaar)"),
    "hibp": N_("Payant · haveibeenpwned.com/API/Key (sinon XposedOrNot, gratuit)"),
}


class SettingRow(QWidget):
    def __init__(self, title: str, text: str, control: QWidget):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 6, 0, 6)
        lay.setSpacing(16)
        col = QGridLayout()
        col.setVerticalSpacing(2)
        col.addWidget(label(title, "H3"), 0, 0)
        col.addWidget(label(text, "Dim", wrap=True), 1, 0)
        lay.addLayout(col, 1)
        lay.addWidget(control, 0, Qt.AlignmentFlag.AlignVCenter)


class SettingsPage(Page):
    def __init__(self, core):
        super().__init__()
        self.core = core
        self._toggles: dict[str, ToggleSwitch] = {}
        self.content.addWidget(HeroBanner(
            _("Paramètres"), _("Réglez la protection, les alertes et les services de vérification."),
            "hero_settings.png", "settings", _("Configuration"), height=180))

        grid = QGridLayout()
        grid.setSpacing(16)

        # ---------------------------------------------------------- profile
        prof = Card()
        prof.body.addWidget(CardHeader(_("Profil & langue"), "", "user"))
        nrow = QHBoxLayout()
        self.name = QLineEdit(core.setting("user_name") or "")
        self.name.setPlaceholderText(_("Votre prénom"))
        nrow.addWidget(self.name, 1)
        nrow.addWidget(button(_("Enregistrer"), "Primary", on_click=self.save_name))
        prof.body.addWidget(label(_("Prénom affiché dans le message de bienvenue"), "Dim"))
        prof.body.addLayout(nrow)
        self.lang = QComboBox()
        for code, name in i18n.LANGUAGES.items():
            self.lang.addItem(name, code)
        self.lang.setCurrentIndex(max(0, self.lang.findData(i18n.language())))
        self.lang.setMinimumWidth(170)
        self.lang.currentIndexChanged.connect(
            lambda _i: core.set_setting("language", self.lang.currentData()))
        prof.body.addWidget(SettingRow(_("Langue de l'interface"),
                                       _("English ou Français. Les nouvelles analyses et alertes"
                                         " utiliseront cette langue."), self.lang))
        prof.body.addStretch(1)
        grid.addWidget(prof, 0, 0)

        # ---------------------------------------------------------- startup
        start = Card()
        start.body.addWidget(CardHeader(_("Arrière-plan & démarrage"), "", "clock"))
        self.autostart = ToggleSwitch(core.autostart_enabled())
        self.autostart.toggled.connect(self.set_autostart)
        self.autostart.setEnabled(sys.platform == "win32")
        start.body.addWidget(SettingRow(
            _("Lancer avec Windows"), _("CyberWitch démarre discrètement dans la zone de"
            " notification et vous protège dès l'ouverture de session."), self.autostart))
        start.body.addWidget(label(_("Fermer la fenêtre ne coupe pas la protection : utilisez"
                                   " « Quitter » dans le menu de la citrouille pour arrêter"
                                   " CyberWitch."), "Dim", wrap=True))
        start.body.addStretch(1)
        grid.addWidget(start, 0, 1)

        # ------------------------------------------------------- protection
        prot = Card()
        prot.body.addWidget(CardHeader(_("Protection"), "", "shield-check"))
        prot.body.addWidget(self._toggle_row(
            "watch_enabled", _("Gardien des téléchargements"),
            _("Analyse automatiquement chaque nouveau fichier des dossiers autorisés.")))
        prot.body.addWidget(self._toggle_row(
            "auto_quarantine", _("Mise en quarantaine automatique"),
            _("Isole immédiatement les fichiers jugés dangereux par le gardien.")))
        defender = find_defender()
        row = self._toggle_row(
            "use_defender", _("Moteur Microsoft Defender"),
            _("Analyse locale par l'antivirus de Windows (aucun envoi en ligne).")
            + ("" if defender else _(" Non disponible sur ce système.")))
        row.findChild(ToggleSwitch).setEnabled(bool(defender))
        prot.body.addWidget(row)
        prot.body.addWidget(self._toggle_row(
            "warn_suspicious_sites", _("Avertir aussi pour les sites suspects"),
            _("L'extension bloque toujours les sites dangereux ; ceci ajoute un avertissement"
            " pour les sites seulement suspects.")))
        prot.body.addWidget(self._toggle_row(
            "feed_auto", _("Mise à jour de la base de phishing"),
            _("Télécharge la liste OpenPhish des sites de phishing actifs toutes les 6 heures.")))
        frow = QHBoxLayout()
        self.feed_state = label("", "Dim", wrap=True)
        frow.addWidget(self.feed_state, 1)
        self.feed_btn = button(_("Mettre à jour"), "Ghost", "refresh", theme.TEXT,
                               on_click=lambda: core.update_feed_if_needed(force=True))
        frow.addWidget(self.feed_btn)
        prot.body.addLayout(frow)
        grid.addWidget(prot, 1, 0)

        # ---------------------------------------------------- notifications
        notif = Card()
        notif.body.addWidget(CardHeader(_("Alertes"), "", "bell"))
        notif.body.addWidget(self._toggle_row(
            "popups", _("Alertes Halloween à l'écran"),
            _("Affiche une alerte animée en bas de l'écran pour chaque menace.")))
        notif.body.addWidget(self._toggle_row(
            "popup_warnings", _("Alerter aussi pour les avertissements"),
            _("Sinon, seuls les dangers déclenchent une alerte à l'écran.")))
        notif.body.addWidget(self._toggle_row("sound", _("Son d'alerte"),
                                              _("Joue un carillon inquiétant avec l'alerte.")))
        self.duration = QSpinBox()
        self.duration.setRange(4, 60)
        self.duration.setSuffix(" s")
        self.duration.setValue(int(core.setting("popup_seconds") or 10))
        self.duration.valueChanged.connect(lambda v: core.set_setting("popup_seconds", v))
        self.duration.setFixedWidth(90)
        notif.body.addWidget(SettingRow(_("Durée d'affichage"), _("Le temps reste figé tant que la"
                                        " souris survole l'alerte."), self.duration))
        notif.body.addStretch(1)
        grid.addWidget(notif, 1, 1)

        # -------------------------------------------------------- API keys
        keys = Card()
        keys.body.addWidget(CardHeader(
            _("Services de vérification en ligne (optionnels)"),
            _("CyberWitch fonctionne sans clé. Ajoutez une clé pour interroger des services"
            " supplémentaires. Les clés sont chiffrées avec votre session Windows (DPAPI)."),
            "key", theme.ORANGE))
        kg = QGridLayout()
        kg.setHorizontalSpacing(12)
        kg.setVerticalSpacing(10)
        self.key_inputs: dict[str, QLineEdit] = {}
        self.key_pills: dict[str, Pill] = {}
        current = core.api_keys()
        for i, (k, name) in enumerate(API_KEYS.items()):
            kg.addWidget(label(name, "H3"), i * 2, 0)
            kg.addWidget(label(_(KEY_HELP[k]), "Dim"), i * 2 + 1, 0)
            edit = QLineEdit()
            edit.setEchoMode(QLineEdit.EchoMode.Password)
            edit.setPlaceholderText(_("Clé enregistrée — saisir pour remplacer") if current.get(k)
                                    else _("Coller la clé API"))
            edit.setMinimumWidth(260)
            kg.addWidget(edit, i * 2, 1, 2, 1)
            pill = Pill()
            kg.addWidget(pill, i * 2, 2, 2, 1)
            save = button(_("Enregistrer"), "Ghost", on_click=lambda _=False, kk=k: self.save_key(kk))
            kg.addWidget(save, i * 2, 3, 2, 1)
            rm = button("", "LinkButton", "trash", theme.TEXT_MUTED,
                        on_click=lambda _=False, kk=k: self.remove_key(kk))
            rm.setToolTip(_("Supprimer la clé"))
            kg.addWidget(rm, i * 2, 4, 2, 1)
            self.key_inputs[k] = edit
            self.key_pills[k] = pill
        kg.setColumnStretch(0, 1)
        keys.body.addLayout(kg)
        grid.addWidget(keys, 2, 0, 1, 2)

        # ---------------------------------------------------------- privacy
        priv = Card()
        priv.body.addWidget(CardHeader(_("Confidentialité & permissions"), "", "lock", theme.SAFE))
        points = [
            _("Les analyses de fichiers sont faites sur votre ordinateur. Un fichier n'est envoyé à"
            " VirusTotal que si vous cliquez sur « Envoyer » et confirmez."),
            _("Seuls les dossiers que vous autorisez sont surveillés, sans sous-dossiers."),
            _("L'extension ne transmet les adresses visitées qu'à CyberWitch, sur cet ordinateur"
            " (127.0.0.1). Les sites sans menace ne sont pas enregistrés dans l'historique."),
            _("Pour les fuites de données, seule l'adresse e-mail est envoyée. CyberWitch ne"
            " demande jamais de mot de passe."),
            _("Des messages analysés, seuls l'objet et l'expéditeur sont conservés."),
        ]
        for pnt in points:
            r = QHBoxLayout()
            r.addWidget(label("•", "Link"), 0, Qt.AlignmentFlag.AlignTop)
            r.addWidget(label(pnt, "Muted", wrap=True), 1)
            priv.body.addLayout(r)
        drow = QHBoxLayout()
        drow.addWidget(button(_("Ouvrir le dossier des données"), "Ghost", "folder", theme.TEXT,
                              on_click=lambda: os.startfile(str(config.DATA_DIR))
                              if sys.platform == "win32" else None))
        drow.addWidget(button(_("Effacer l'historique"), "Danger", "trash",
                              on_click=self.clear_history))
        drow.addStretch(1)
        priv.body.addLayout(drow)
        priv.body.addWidget(label(_("Données locales : {path}", path=config.DATA_DIR), "Dim", selectable=True))
        priv.body.addWidget(label(_("CyberWitch {version} — Créé par {author} · {tagline}",
                                    version=config.VERSION, author=config.AUTHOR,
                                    tagline=config.TAGLINE), "Muted"))
        grid.addWidget(priv, 3, 0, 1, 2)

        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self.content.addLayout(grid)
        self.content.addStretch(1)
        core.feed_updated.connect(self._feed_msg)
        self.refresh()

    def _toggle_row(self, key: str, title: str, text: str) -> SettingRow:
        t = ToggleSwitch(bool(self.core.setting(key)))
        t.toggled.connect(lambda on, k=key: self.core.set_setting(k, on))
        self._toggles[key] = t
        return SettingRow(title, text, t)

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        for key, toggle in self._toggles.items():  # values may change from other pages
            toggle.blockSignals(True)
            toggle.setChecked(bool(self.core.setting(key)))
            toggle.blockSignals(False)
        keys = self.core.api_keys()
        for k, pill in self.key_pills.items():
            pill.set_level("protected" if keys.get(k) else "info",
                           _("Configurée") if keys.get(k) else _("Non configurée"))
        upd = self.core.feed.updated_at
        self.feed_state.setText(_("{n} sites de phishing actifs en base · mise à jour {when}",
                                  n=self.core.feed.size, when=time_ago(upd)))

    def _feed_msg(self, msg: str) -> None:
        self.refresh()
        self.feed_state.setText(msg)

    def save_name(self) -> None:
        self.core.set_setting("user_name", self.name.text().strip()[:40])
        self.core.stats_changed.emit()

    def set_autostart(self, on: bool) -> None:
        try:
            self.core.set_autostart(on)
        except OSError as exc:
            info(self, _("Démarrage automatique"), _("Impossible de modifier le démarrage : {error}", error=exc),
                 error=True)

    def save_key(self, k: str) -> None:
        value = self.key_inputs[k].text().strip()
        if not value:
            return
        self.core.set_api_key(k, value)
        self.key_inputs[k].clear()
        self.key_inputs[k].setPlaceholderText(_("Clé enregistrée — saisir pour remplacer"))
        self.refresh()

    def remove_key(self, k: str) -> None:
        if not self.core.api_keys().get(k):
            return
        if confirm(self, _("Supprimer la clé"), _("Supprimer la clé {name} ?", name=API_KEYS[k]),
                   N_("Supprimer")):
            self.core.set_api_key(k, "")
            self.key_inputs[k].setPlaceholderText(_("Coller la clé API"))
            self.refresh()

    def clear_history(self) -> None:
        if confirm(self, _("Effacer l'historique"),
                   _("Effacer toutes les analyses, alertes et vérifications de fuites ? La"
                   " quarantaine et les réglages sont conservés. Action définitive."), _("Effacer")):
            self.core.db.clear_history()
            for kind in ("url", "file", "phishing", "leak"):
                self.core.history_changed.emit(kind)
            self.core.stats_changed.emit()
