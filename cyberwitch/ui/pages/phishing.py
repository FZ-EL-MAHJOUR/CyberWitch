"""Feature 4 — Phishing Detector."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QGridLayout, QHBoxLayout, QPlainTextEdit, QVBoxLayout

from ...i18n import N_, _
from ...engines.phishing import category_label, sample_message
from .. import theme
from ..widgets import (
    Card, CardHeader, FindingRow, HeroBanner, IconTile, Page, Pill, VerdictPanel, button,
    clear_layout, fmt_datetime, label,
)
from .common import HistoryTable, verdict_pill

CATEGORY_ICONS = {
    "links": ("globe", theme.DANGER), "sender": ("user", theme.ORANGE),
    "sensitive": ("key", theme.WARNING), "manipulation": ("wand", theme.PURPLE),
    "attachments": ("file", theme.INFO),
}
MESSAGES = {
    "dangerous": N_("Ce message présente plusieurs signes d'hameçonnage. Ne cliquez sur aucun lien,"
                 " n'ouvrez pas les pièces jointes et ne répondez pas."),
    "suspicious": N_("Ce message contient des éléments suspects. Contactez l'organisme concerné par"
                  " un moyen officiel (site tapé à la main, numéro habituel) pour vérifier."),
    "clean": N_("Aucun indicateur de phishing détecté par les règles de CyberWitch. Restez"
             " vigilant si le message vous demande une action inhabituelle."),
    "unknown": N_("Le message n'a pas pu être analysé."),
}


class CategoryBox(Card):
    def __init__(self, key: str):
        super().__init__(flat=True, padding=14, spacing=8)
        icon_name, color = CATEGORY_ICONS[key]
        head = QHBoxLayout()
        head.setSpacing(10)
        head.addWidget(IconTile(icon_name, color, 32))
        head.addWidget(label(category_label(key), "H3"), 1)
        self.count = Pill("0", "protected")
        head.addWidget(self.count)
        self.body.addLayout(head)
        self.items = QVBoxLayout()
        self.items.setSpacing(6)
        self.body.addLayout(self.items)
        self.body.addStretch(1)

    def set_items(self, findings: list[dict]) -> None:
        clear_layout(self.items)
        real = [f for f in findings if f.get("severity") != "info"]
        self.count.set_level("danger" if any(f["severity"] in ("high", "critical") for f in real)
                             else "warning" if real else "protected",
                             str(len(real)) if real else _("RAS"))
        if not findings:
            self.items.addWidget(label(_("Aucun signe relevé."), "Dim"))
        for f in findings:
            self.items.addWidget(FindingRow(f))


class PhishingPage(Page):
    def __init__(self, core):
        super().__init__()
        self.core = core
        self.content.addWidget(HeroBanner(
            _("Phishing Detector"), _("Détection des messages frauduleux : liens piégés, faux"
            " expéditeurs, demandes de données et manipulation."), "hero_phishing.png", "mail",
            _("Fonctionnalité 4"), accent=theme.DANGER))

        card = Card()
        card.body.addWidget(CardHeader(
            _("Analyser un e-mail, un SMS ou un message"),
            _("Collez le texte du message ou importez un e-mail enregistré (.eml). Pour un e-mail"
              " complet avec en-têtes : « Afficher l'original » dans Gmail / Outlook."), "search"))
        self.editor = QPlainTextEdit()
        self.editor.setPlaceholderText(
            _("Collez ici le message suspect…\n\nCyberWitch ne vous demandera jamais votre mot de"
            " passe : ne le collez pas."))
        self.editor.setMinimumHeight(190)
        card.body.addWidget(self.editor)
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.go = button(_("Analyser le message"), "Primary", "shield-check", on_click=self.run)
        bar.addWidget(self.go)
        bar.addWidget(button(_("Importer un .eml"), "Ghost", "upload", theme.TEXT,
                             on_click=self.import_eml))
        bar.addWidget(button(_("Exemple de phishing"), "Ghost", "eye", theme.TEXT,
                             on_click=lambda: self.editor.setPlainText(sample_message())))
        bar.addStretch(1)
        bar.addWidget(button(_("Effacer"), "LinkButton", on_click=self.editor.clear))
        card.body.addLayout(bar)
        self.state = label("", "Dim", wrap=True)
        card.body.addWidget(self.state)
        self.content.addWidget(card)

        self.result = Card()
        self.result.body.addWidget(CardHeader(_("Diagnostic"), "", "shield"))
        self.meta = label("", "Muted", wrap=True, selectable=True)
        self.result.body.addWidget(self.meta)
        self.verdict = VerdictPanel()
        self.result.body.addWidget(self.verdict)
        grid = QGridLayout()
        grid.setSpacing(12)
        self.boxes = {k: CategoryBox(k) for k in ("links", "sender", "sensitive",
                                                    "manipulation")}
        for i, k in enumerate(self.boxes):
            grid.addWidget(self.boxes[k], i // 2, i % 2)
        self.attach = CategoryBox("attachments")
        grid.addWidget(self.attach, 2, 0, 1, 2)
        self.result.body.addLayout(grid)
        self.result.hide()
        self.content.addWidget(self.result)

        hist = Card()
        hist.body.addWidget(CardHeader(_("Messages analysés"), _("Seuls l'objet et l'expéditeur sont"
                                       " conservés, jamais le contenu."), "clock"))
        self.table = HistoryTable([_("Date"), _("Objet / expéditeur"), _("Résultat"), _("Score")])
        hist.body.addWidget(self.table)
        self.content.addWidget(hist)
        self.content.addStretch(1)
        core.history_changed.connect(lambda k: k == "phishing" and self.load_history())
        self.load_history()

    def import_eml(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(
            self, _("Importer un e-mail"), "", _("E-mails (*.eml *.txt);;Tous les fichiers (*)"))
        if not path:
            return
        try:
            raw = Path(path).read_bytes()
        except OSError as exc:
            self.state.setText(_("Lecture impossible : {error}", error=exc))
            return
        if len(raw) > 15 * 1024 * 1024:
            self.state.setText(_("Fichier trop volumineux (15 Mo maximum)."))
            return
        self.editor.setPlainText(raw.decode("utf-8", "replace")[:200000])
        self._run(raw)

    def run(self) -> None:
        text = self.editor.toPlainText()
        if not text.strip():
            self.state.setText(_("Collez d'abord un message à analyser."))
            return
        self._run(text)

    def _run(self, raw) -> None:
        self.go.setEnabled(False)
        self.state.setText(_("Analyse du message…"))
        self.core.run_async(lambda: self.core.analyse_message(raw), self._done)

    def _done(self, res, err) -> None:
        self.go.setEnabled(True)
        if err:
            self.state.setText(_("Erreur pendant l'analyse : {error}", error=err))
            return
        self.state.setText("")
        data = res.to_dict()
        extra = data["extra"]
        meta = []
        if extra.get("sender"):
            meta.append(_("De : {sender}", sender=extra["sender"]))
        if extra.get("subject"):
            meta.append(_("Objet : {subject}", subject=extra["subject"]))
        if extra.get("links"):
            meta.append(_("{n} lien(s) trouvé(s)", n=len(extra["links"])))
        self.meta.setText("   ·   ".join(meta) or _("Message texte"))
        headline = _("The witch is trying to steal your identity!") \
            if data["verdict"] == "dangerous" else None
        # the categories below already list every finding: keep the panel compact
        compact = dict(data)
        compact["findings"] = []
        self.verdict.show_result(compact, _(MESSAGES[data["verdict"]])
                                 if data["verdict"] in MESSAGES else None, headline=headline)
        cats = extra.get("categories", {})
        for k, box in self.boxes.items():
            box.set_items(cats.get(k, []))
        self.attach.setVisible(bool(cats.get("attachments")) or bool(extra.get("attachments")))
        self.attach.set_items(cats.get("attachments", []))
        self.result.show()

    def load_history(self) -> None:
        self.table.setRowCount(0)
        for r in self.core.db.phishing_history(100):
            title = r["subject"] or r["sender"] or _("Message texte")
            if r["subject"] and r["sender"]:
                title = f"{r['subject']} — {r['sender']}"
            self.table.add_row([fmt_datetime(r["created_at"]), title, "", f"{r['score']}/100"],
                               {2: verdict_pill(r["verdict"])}, data=r["id"])
        self.table.fit_height(6)
