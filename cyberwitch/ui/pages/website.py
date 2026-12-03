"""Feature 2 — Website Protection."""
from __future__ import annotations

import os
import subprocess
import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget

from ...i18n import N_, _
from ... import config
from .. import theme
from ..widgets import (
    Card, CardHeader, HeroBanner, IconTile, Page, StatusDot, VerdictPanel, button, label,
    time_ago, fmt_datetime,
)
from ...engines.common import verdict_label
from .common import ORIGIN_LABELS, HistoryTable, confirm, verdict_pill

MESSAGES = {
    "dangerous": N_("Ce site présente des signes de phishing ou de logiciel malveillant."
                 " Évitez de le visiter et ne saisissez aucune information."),
    "suspicious": N_("Ce site présente des signes suspects. Vérifiez soigneusement l'adresse avant"
                  " de saisir la moindre information."),
    "clean": N_("Aucun indicateur de menace n'a été trouvé par les vérifications ci-dessous."
             " Restez attentif : aucune analyse n'est infaillible."),
    "unknown": N_("Cette adresse n'a pas pu être analysée."),
}


def open_folder(path: str) -> None:
    if sys.platform == "win32":
        os.startfile(path)  # noqa: S606 (opening a local folder chosen by us)
    else:
        subprocess.Popen(["xdg-open", path])


class WebsitePage(Page):
    def __init__(self, core):
        super().__init__()
        self.core = core
        self.content.addWidget(HeroBanner(
            _("Website Protection"), _("Analyse automatique des sites web : CyberWitch vérifie chaque"
            " adresse avant que vous ne poursuiviez."), "hero_website.png", "globe",
            _("Fonctionnalité 2"), accent=theme.PURPLE))

        check = Card()
        check.body.addWidget(CardHeader(_("Vérifier une adresse"),
                                        _("Collez un lien reçu par message, e-mail ou trouvé sur"
                                        " un réseau social."), "search"))
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.input = QLineEdit()
        self.input.setPlaceholderText("https://exemple.com/connexion")
        self.input.setMinimumHeight(44)
        self.input.returnPressed.connect(self.run_check)
        bar.addWidget(self.input, 1)
        self.go = button(_("Vérifier"), "Primary", "shield-check", on_click=self.run_check)
        self.go.setMinimumHeight(44)
        bar.addWidget(self.go)
        check.body.addLayout(bar)
        self.state = label("", "Dim")
        check.body.addWidget(self.state)
        self.verdict = VerdictPanel()
        check.body.addWidget(self.verdict)
        self.content.addWidget(check)

        lower = QHBoxLayout()
        lower.setSpacing(16)
        hist = Card()
        clear = button(_("Effacer"), "Ghost", "trash", theme.TEXT_MUTED, on_click=self.clear_history)
        hist.body.addWidget(CardHeader(_("Historique des sites vérifiés"),
                                       _("Vos vérifications manuelles et les sites suspects"
                                       " interceptés dans le navigateur."), "clock",
                                       right=clear))
        self.table = HistoryTable([_("Date"), _("Adresse"), _("Résultat"), _("Score"), _("Origine")])
        self.table.cellDoubleClicked.connect(self._reopen)
        hist.body.addWidget(self.table)
        lower.addWidget(hist, 3)

        ext = Card()
        ext.body.addWidget(CardHeader(_("Extension navigateur"),
                                      _("Vérifie automatiquement chaque site que vous ouvrez."),
                                      "plug", theme.ORANGE))
        status = QHBoxLayout()
        self.ext_dot = StatusDot()
        status.addWidget(self.ext_dot)
        self.ext_state = label("", "H3")
        status.addWidget(self.ext_state, 1)
        ext.body.addLayout(status)
        self.ext_detail = label("", "Dim", wrap=True)
        ext.body.addWidget(self.ext_detail)
        steps = [
            _("Ouvrez chrome://extensions (ou edge://extensions)."),
            _("Activez le « Mode développeur »."),
            _("Cliquez sur « Charger l'extension non empaquetée »."),
            _("Sélectionnez le dossier « extension » de CyberWitch."),
        ]
        grid = QGridLayout()
        grid.setVerticalSpacing(8)
        for i, s in enumerate(steps):
            num = label(str(i + 1))
            num.setFixedSize(24, 24)
            num.setAlignment(Qt.AlignmentFlag.AlignCenter)
            num.setStyleSheet(f"background: {theme.ORANGE}; color: #1a0a00; border-radius: 12px;"
                              " font-weight: 800;")
            grid.addWidget(num, i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(label(s, "Muted", wrap=True), i, 1)
        ext.body.addLayout(grid)
        btns = QHBoxLayout()
        btns.addWidget(button(_("Ouvrir le dossier"), "Orange", "folder", "#1a0a00",
                              on_click=lambda: open_folder(str(config.EXTENSION_DIR))))
        btns.addWidget(button(_("Copier l'adresse"), "Ghost", "copy", theme.TEXT_MUTED,
                              on_click=lambda: QGuiApplication.clipboard().setText(
                                  "chrome://extensions")))
        ext.body.addLayout(btns)
        ext.body.addStretch(1)
        lower.addWidget(ext, 2)
        self.content.addLayout(lower)
        self.content.addStretch(1)

        core.history_changed.connect(lambda kind: kind == "url" and self.load_history())
        core.protection_changed.connect(self.refresh_extension)
        self.load_history()
        self.refresh_extension()

    def on_show(self) -> None:
        self.refresh_extension()
        self.input.setFocus()

    # ---------------------------------------------------------------- check
    def run_check(self) -> None:
        url = self.input.text().strip()
        if not url:
            self.state.setText(_("Saisissez une adresse à vérifier."))
            return
        self.go.setEnabled(False)
        self.state.setText(_("La sorcière consulte ses grimoires… (heuristiques, flux de menaces,"
                           " services en ligne configurés)"))
        self.core.run_async(lambda: self.core.check_url(url, "manual"), self._done)

    def _done(self, res, err) -> None:
        self.go.setEnabled(True)
        if err:
            self.state.setText(_("Erreur pendant l'analyse : {error}", error=err))
            return
        self.state.setText("")
        self.show_result(res.to_dict())

    def show_result(self, data: dict) -> None:
        verdict = data.get("verdict", "unknown")
        self.verdict.clear_actions()
        if verdict in ("dangerous", "suspicious"):
            self.verdict.add_action(button(_("Copier le rapport"), "Ghost", "copy", theme.TEXT,
                                           on_click=lambda: self._copy_report(data)))
        self.verdict.show_result(data, _(MESSAGES[verdict]) if verdict in MESSAGES else None,
                                 data.get("target"))

    @staticmethod
    def _copy_report(data: dict) -> None:
        lines = [_("Rapport CyberWitch — {target}", target=data.get("target")),
                 _("Verdict : {label} ({score}/100)",
                   label=verdict_label(data.get("verdict", "unknown")), score=data.get("score"))]
        lines += [f"- {f['title']} : {f['detail']}" for f in data.get("findings", [])]
        QGuiApplication.clipboard().setText("\n".join(lines))

    # -------------------------------------------------------------- history
    def load_history(self) -> None:
        self.table.setRowCount(0)
        for r in self.core.db.url_history(200):
            self.table.add_row(
                [fmt_datetime(r["created_at"]), r["url"], "", f"{r['score']}/100",
                 _(ORIGIN_LABELS.get(r["origin"], r["origin"]))],
                {2: verdict_pill(r["verdict"])}, data=r["id"], tooltip=r["url"])
        self.table.fit_height(8)

    def _reopen(self, row: int, _col: int) -> None:
        rid = self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        for r in self.core.db.url_history(500):
            if r["id"] == rid:
                self.input.setText(r["url"])
                self.show_result({"verdict": r["verdict"], "score": r["score"],
                                  "findings": r["findings"], "sources": r["sources"],
                                  "target": r["url"]})
                self.verticalScrollBar().setValue(0)
                break

    def clear_history(self) -> None:
        if confirm(self, _("Effacer l'historique"),
                   _("Supprimer l'historique des sites vérifiés ? Cette action est définitive."),
                   _("Effacer")):
            self.core.db.execute("DELETE FROM url_checks")
            self.core.stats_changed.emit()
            self.load_history()

    # ------------------------------------------------------------ extension
    def refresh_extension(self) -> None:
        connected = self.core.extension_connected()
        last = self.core.setting("extension_last_seen")
        if not self.core.api.running:
            self.ext_dot.set_color(theme.DANGER)
            self.ext_state.setText(_("Service local indisponible"))
            self.ext_detail.setText(_("Le port {port} est occupé ({error}). Fermez l'autre"
                                      " programme puis redémarrez CyberWitch.",
                                      port=config.API_PORT, error=self.core.api.error))
            return
        self.ext_dot.set_color(theme.SAFE if connected else theme.WARNING)
        self.ext_state.setText(_("Extension connectée") if connected else _("Extension non détectée"))
        self.ext_detail.setText(
            (_("Dernier contact {when}.", when=time_ago(last)) + " " if last else "")
            + _("Service local actif sur 127.0.0.1:{port} (accessible uniquement depuis cet"
                " ordinateur).", port=self.core.api.port))
