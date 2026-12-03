"""Feature 3 — File Protection (manual analysis of PDFs, documents and downloads)."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QGridLayout, QHBoxLayout

from ...i18n import N_, _
from .. import theme
from ..widgets import (
    Card, CardHeader, DropZone, HeroBanner, Page, VerdictPanel, button, fmt_datetime, fmt_size,
    label,
)
from .common import ACTION_LABELS, ORIGIN_LABELS, HistoryTable, confirm, info, verdict_pill

TYPE_LABELS = {
    "pdf": N_("Document PDF"), "zip": N_("Archive ZIP / document Office"), "ole": N_("Document Office (ancien)"),
    "exe": N_("Programme Windows"), "lnk": N_("Raccourci Windows"), "html": N_("Page web"), "svg": N_("Image SVG"),
    "text": N_("Texte / script"), "rtf": N_("Document RTF"), "iso": N_("Image disque"), "rar": N_("Archive RAR"),
    "7z": N_("Archive 7-Zip"), "gzip": N_("Archive GZIP"), "image/media": N_("Image / média"),
    "binary": N_("Fichier binaire"), "elf": N_("Programme Linux"),
}

MESSAGES = {
    "dangerous": N_("Ne l'ouvrez pas. Ce fichier contient de véritables indicateurs de menace :"
                 " placez-le en quarantaine ou supprimez-le."),
    "suspicious": N_("Ce fichier présente des caractéristiques suspectes. Une vérification"
                  " supplémentaire est nécessaire avant de l'ouvrir."),
    "clean": N_("Aucune menace détectée par les analyses listées ci-dessous. Un fichier n'est"
                " jamais garanti sain à 100 % : ouvrez-le seulement si vous l'attendiez."),
    "unknown": N_("Le fichier n'a pas pu être analysé."),
}


class FilesPage(Page):
    def __init__(self, core, window=None):
        super().__init__()
        self.core = core
        self.window_ref = window
        self.current: dict | None = None
        self.content.addWidget(HeroBanner(
            _("File Protection"), _("Analyse sécurisée de vos fichiers : PDF, documents Office,"
            " archives, scripts et programmes."), "hero_files.png", "file", _("Fonctionnalité 3"),
            accent=theme.PURPLE))

        top = QHBoxLayout()
        top.setSpacing(16)
        drop_card = Card()
        drop_card.body.addWidget(CardHeader(_("Analyser un fichier"),
                                            _("Le fichier est analysé sur votre ordinateur :"
                                            " rien n'est envoyé en ligne sans votre accord."),
                                            "upload"))
        self.drop = DropZone(_("Déposez un fichier ici"), _("ou cliquez pour parcourir — PDF, Word,"
                             " Excel, ZIP, EXE, scripts…"))
        self.drop.file_chosen.connect(self.scan)
        drop_card.body.addWidget(self.drop)
        self.state = label("", "Dim", wrap=True)
        drop_card.body.addWidget(self.state)
        top.addWidget(drop_card, 3)

        how = Card()
        how.body.addWidget(CardHeader(_("Ce que la sorcière vérifie"), "", "wand", theme.ORANGE))
        checks = [
            (_("Identité"), _("Empreinte SHA-256, vrai type du fichier, double extension")),
            (_("PDF"), _("JavaScript automatique, actions Launch, fichiers cachés, exploits connus,"
                    " liens piégés")),
            (_("Office"), _("Macros auto-exécutables, modèles distants, champs DDE")),
            (_("Archives & scripts"), _("Programmes cachés, commandes PowerShell dangereuses")),
            (_("Origine"), _("Site d'où le fichier a été téléchargé")),
            (_("Antivirus"), _("Microsoft Defender en local ; VirusTotal si configuré")),
        ]
        grid = QGridLayout()
        grid.setVerticalSpacing(8)
        grid.setHorizontalSpacing(10)
        for i, (t, d) in enumerate(checks):
            k = label(t, "H3")
            k.setStyleSheet(f"color: {theme.ORANGE_LIGHT};")
            grid.addWidget(k, i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(label(d, "Muted", wrap=True), i, 1)
        grid.setColumnStretch(1, 1)
        how.body.addLayout(grid)
        how.body.addStretch(1)
        top.addWidget(how, 2)
        self.content.addLayout(top)

        self.result_card = Card()
        self.result_card.body.addWidget(CardHeader(_("Résultat de l'analyse"), "", "shield-check"))
        self.meta = QGridLayout()
        self.meta.setHorizontalSpacing(18)
        self.meta.setVerticalSpacing(6)
        self.meta_labels = {}
        for i, key in enumerate((_("Nom"), _("Taille"), _("Type"), "SHA-256", _("Provenance"))):
            self.meta.addWidget(label(key, "Dim"), i, 0)
            v = label("", "Muted", wrap=True, selectable=True)
            self.meta.addWidget(v, i, 1)
            self.meta_labels[key] = v
        self.meta.setColumnStretch(1, 1)
        self.result_card.body.addLayout(self.meta)
        self.verdict = VerdictPanel()
        self.result_card.body.addWidget(self.verdict)
        self.result_card.hide()
        self.content.addWidget(self.result_card)

        hist = Card()
        hist.body.addWidget(CardHeader(_("Fichiers analysés"), _("Analyses manuelles et détections"
                                       " automatiques."), "clock"))
        self.table = HistoryTable([_("Date"), _("Fichier"), _("Résultat"), _("Score"), _("Origine"), _("Action")])
        self.table.cellDoubleClicked.connect(self._reopen)
        hist.body.addWidget(self.table)
        self.content.addWidget(hist)
        self.content.addStretch(1)

        core.history_changed.connect(lambda k: k in ("file", "quarantine") and self.load_history())
        self.load_history()

    # ------------------------------------------------------------------- scan
    def scan(self, path: str) -> None:
        p = Path(path)
        if not p.is_file():
            self.state.setText(_("Sélectionnez un fichier (pas un dossier)."))
            return
        self.drop.setEnabled(False)
        self.state.setText(_("Analyse de « {name} » en cours… (Microsoft Defender peut prendre"
                             " quelques secondes)", name=p.name))
        self.core.run_async(lambda: self.core.scan_file(p, "manual"), self._done)

    def _done(self, out, err) -> None:
        self.drop.setEnabled(True)
        if err:
            self.state.setText(_("Erreur pendant l'analyse : {error}", error=err))
            return
        res, scan_id = out
        self.state.setText("")
        data = res.to_dict()
        data["id"] = scan_id
        data["path"] = res.target
        self.show_result(data)

    def show_result(self, data: dict) -> None:
        self.current = data
        extra = data.get("extra", {})
        self.meta_labels[_("Nom")].setText(extra.get("name") or Path(data.get("path", "")).name)
        self.meta_labels[_("Taille")].setText(fmt_size(extra.get("size")))
        self.meta_labels[_("Type")].setText(_(TYPE_LABELS[extra["type"]]) if extra.get("type") in TYPE_LABELS else (
                                                         extra.get("type", "—")))
        self.meta_labels["SHA-256"].setText(extra.get("sha256") or "—")
        origin = extra.get("origin_url")
        self.meta_labels[_("Provenance")].setText(origin or _("Inconnue (pas de marque Internet)"))
        verdict = data.get("verdict", "unknown")
        self.verdict.clear_actions()
        exists = Path(data.get("path", "")).exists()
        if verdict in ("dangerous", "suspicious") and exists:
            self.verdict.add_action(button(_("Mettre en quarantaine"), "Danger", "lock",
                                           on_click=self.quarantine))
            self.verdict.add_action(button(_("Ne pas ouvrir · supprimer"), "Ghost", "trash",
                                           theme.TEXT, on_click=self.delete))
        if extra.get("sha256"):
            self.verdict.add_action(button(_("Copier SHA-256"), "Ghost", "copy", theme.TEXT,
                                           on_click=lambda: QGuiApplication.clipboard().setText(
                                               extra["sha256"])))
        if exists and self.core.api_keys().get("vt"):
            self.verdict.add_action(button(_("Envoyer à VirusTotal…"), "Ghost", "upload", theme.TEXT,
                                           on_click=self.upload_vt))
        headline = None
        if verdict == "dangerous" and extra.get("type") == "pdf":
            headline = _("A cursed document has been detected!")
        self.verdict.show_result(data, _(MESSAGES[verdict]) if verdict in MESSAGES else None,
                                 headline=headline)
        self.result_card.show()

    # ---------------------------------------------------------------- actions
    def quarantine(self) -> None:
        if not self.current:
            return
        try:
            self.core.quarantine_scan(self.current["id"])
        except Exception as exc:
            info(self, _("Quarantaine impossible"), str(exc), error=True)
            return
        self.verdict.clear_actions()
        self.state.setText(_("Fichier placé en quarantaine. Retrouvez-le dans Protection"
                           " Anti-Malware."))

    def delete(self) -> None:
        if not self.current:
            return
        name = Path(self.current.get("path", "")).name
        if not confirm(self, _("Supprimer le fichier"),
                       _("Supprimer définitivement « {name} » ? Il ne passera pas par la"
                         " corbeille et ne pourra pas être récupéré.", name=name),
                       N_("Supprimer")):
            return
        try:
            self.core.delete_scanned_file(self.current["id"])
        except Exception as exc:
            info(self, _("Suppression impossible"), str(exc), error=True)
            return
        self.verdict.clear_actions()
        self.state.setText(_("Fichier supprimé."))

    def upload_vt(self) -> None:
        if not self.current:
            return
        path = self.current.get("path", "")
        if not confirm(self, _("Envoyer à VirusTotal"),
                       _("Le fichier « {name} » va être envoyé à VirusTotal (Google)."
                         " Les fichiers envoyés peuvent être consultés par des chercheurs en"
                         " sécurité.\n\nN'envoyez jamais de document personnel ou"
                         " confidentiel. Continuer ?", name=Path(path).name), N_("Envoyer")):
            return
        self.state.setText(_("Envoi à VirusTotal et analyse par ~70 antivirus (jusqu'à 90 s)…"))
        self.core.run_async(lambda: self.core.upload_to_virustotal(path), self._vt_done)

    def _vt_done(self, out, err) -> None:
        if err:
            self.state.setText(_("VirusTotal : {error}", error=err))
            return
        if not out.get("completed"):
            self.state.setText(_("VirusTotal : analyse toujours en cours, relancez l'analyse du"
                               " fichier dans quelques minutes."))
            return
        mal = out.get("malicious", 0)
        self.state.setText(_("VirusTotal : {mal} antivirus détectent une menace, {clean} n'ont"
                             " rien trouvé.", mal=mal, clean=out.get("undetected", 0)))
        if mal:
            self.core.notify("danger" if mal >= 3 else "warning",
                             _("A cursed file has been detected!") if mal >= 3
                             else _("A monster is hiding!"),
                             _("VirusTotal : {n} moteur(s) signalent « {name} ».", n=mal,
                               name=Path(self.current.get("path", "")).name), "malware")

    # ---------------------------------------------------------------- history
    def load_history(self) -> None:
        self.table.setRowCount(0)
        for r in self.core.db.file_history(200):
            self.table.add_row(
                [fmt_datetime(r["created_at"]), r["name"], "", f"{r['score']}/100",
                 _(ORIGIN_LABELS.get(r["origin"], r["origin"])),
                 _(ACTION_LABELS.get(r["action"], r["action"]))],
                {2: verdict_pill(r["verdict"])}, data=r["id"], tooltip=r["path"])
        self.table.fit_height(8)

    def _reopen(self, row: int, _c: int) -> None:
        sid = self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        r = self.core.db.get_file_scan(sid)
        if not r:
            return
        self.show_result({"id": r["id"], "path": r["path"], "verdict": r["verdict"],
                          "score": r["score"], "findings": r["findings"], "sources": r["sources"],
                          "extra": {"name": r["name"], "size": r["size"], "sha256": r["sha256"],
                                    "type": r["file_type"]}})
        self.verticalScrollBar().setValue(self.result_card.y() - 20)
