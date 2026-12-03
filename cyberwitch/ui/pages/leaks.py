"""Feature 6 — Protection contre les fuites de données."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLineEdit, QVBoxLayout, QWidget

from ...i18n import _
from ...engines import breach
from .. import theme
from ..widgets import (
    Card, CardHeader, EmptyState, FlowLayout, HeroBanner, IconTile, Page, Pill, ToggleSwitch,
    button, clear_layout, label, time_ago,
)
from .common import confirm, info


class BreachCard(Card):
    def __init__(self, b: dict):
        super().__init__(flat=True, padding=14, spacing=6)
        has_pw = any("password" in c.lower() for c in b.get("classes", []))
        head = QHBoxLayout()
        head.setSpacing(10)
        head.addWidget(IconTile("database", theme.DANGER if has_pw else theme.ORANGE, 34))
        col = QVBoxLayout()
        col.setSpacing(0)
        col.addWidget(label(b.get("name", "?"), "H3"))
        sub = " · ".join(x for x in (b.get("domain"), str(b.get("date") or "")) if x)
        col.addWidget(label(sub, "Dim"))
        head.addLayout(col, 1)
        if has_pw:
            head.addWidget(Pill(_("Mots de passe exposés"), "danger"))
        self.body.addLayout(head)
        desc = (b.get("description") or "").strip()
        if desc:
            d = label(desc[:360] + ("…" if len(desc) > 360 else ""), "Muted", wrap=True)
            self.body.addWidget(d)
        chips_host = QWidget()
        chips = FlowLayout(chips_host, spacing=6)
        for c in breach.translate_classes(b.get("classes", []))[:14]:
            chip = label(c)
            danger = c in (_("Mots de passe"), _("Cartes bancaires"), _("Numéros de compte bancaire"),
                           _("Pièces d'identité"), _("Questions de sécurité"))
            color = theme.DANGER if danger else theme.TEXT_MUTED
            chip.setStyleSheet(f"color: {color}; border: 1px solid {theme.BORDER};"
                               " border-radius: 10px; padding: 2px 9px; font-size: 8.5pt;")
            chips.addWidget(chip)
        self.body.addWidget(chips_host)


class LeaksPage(Page):
    def __init__(self, core):
        super().__init__()
        self.core = core
        self.content.addWidget(HeroBanner(
            _("Protection contre les fuites de données"),
            _("Surveillance de vos informations personnelles dans les fuites de données connues."
            " Aucun mot de passe ne vous sera jamais demandé."), "hero_leaks.png", "database",
            _("Fonctionnalité 6"), accent=theme.ORANGE))

        top = QHBoxLayout()
        top.setSpacing(16)
        mail = Card()
        mail.body.addWidget(CardHeader(_("Mon adresse e-mail a-t-elle fuité ?"),
                                       _("Seule l'adresse est envoyée à une source reconnue"
                                       " (XposedOrNot, ou Have I Been Pwned si configuré)."),
                                       "mail", theme.ORANGE))
        bar = QHBoxLayout()
        self.email = QLineEdit()
        self.email.setPlaceholderText("prenom.nom@exemple.com")
        self.email.setMinimumHeight(42)
        self.email.returnPressed.connect(self.check_email)
        bar.addWidget(self.email, 1)
        self.go_mail = button(_("Vérifier"), "Orange", "search", "#1a0a00",
                              on_click=self.check_email)
        self.go_mail.setMinimumHeight(42)
        bar.addWidget(self.go_mail)
        mail.body.addLayout(bar)
        self.watch_mail = button(_("Surveiller cette adresse"), "LinkButton",
                                 on_click=lambda: self.watch("email", self.email.text()))
        mail.body.addWidget(self.watch_mail, 0, Qt.AlignmentFlag.AlignLeft)
        mail.body.addStretch(1)
        top.addWidget(mail, 1)

        svc = Card()
        svc.body.addWidget(CardHeader(_("Un service que j'utilise a-t-il été piraté ?"),
                                      _("Comparaison avec le catalogue public des fuites"
                                      " vérifiées (Have I Been Pwned)."), "globe", theme.PURPLE))
        bar2 = QHBoxLayout()
        self.service = QLineEdit()
        self.service.setPlaceholderText(_("linkedin.com, adobe.com, canva.com…"))
        self.service.setMinimumHeight(42)
        self.service.returnPressed.connect(self.check_service)
        bar2.addWidget(self.service, 1)
        self.go_svc = button(_("Vérifier"), "Primary", "search", on_click=self.check_service)
        self.go_svc.setMinimumHeight(42)
        bar2.addWidget(self.go_svc)
        svc.body.addLayout(bar2)
        self.watch_svc = button(_("Surveiller ce service"), "LinkButton",
                                on_click=lambda: self.watch("service", self.service.text()))
        svc.body.addWidget(self.watch_svc, 0, Qt.AlignmentFlag.AlignLeft)
        svc.body.addStretch(1)
        top.addWidget(svc, 1)
        self.content.addLayout(top)

        self.state = label("", "Dim", wrap=True)
        self.content.addWidget(self.state)

        self.result = Card()
        self.result_head = QVBoxLayout()
        self.result.body.addLayout(self.result_head)
        res_row = QHBoxLayout()
        res_row.setSpacing(16)
        left = QVBoxLayout()
        left.setSpacing(8)
        self.breaches = QVBoxLayout()
        self.breaches.setSpacing(8)
        left.addLayout(self.breaches)
        left.addStretch(1)
        res_row.addLayout(left, 3)
        self.reco = Card(flat=True)
        self.reco.setStyleSheet(
            f"QFrame#CardFlat {{ background: rgba(249,115,22,0.08); border: 1px solid"
            f" {theme.ORANGE}; border-radius: 12px; }}")
        res_row.addWidget(self.reco, 2, Qt.AlignmentFlag.AlignTop)
        self.result.body.addLayout(res_row)
        self.result.hide()
        self.content.addWidget(self.result)

        mon = Card()
        self.monitor_toggle = ToggleSwitch(bool(core.setting("leak_monitor")))
        self.monitor_toggle.toggled.connect(lambda on: core.set_setting("leak_monitor", on))
        mon.body.addWidget(CardHeader(_("Surveillance continue"),
                                      _("Vérification automatique une fois par jour : vous êtes"
                                      " averti dès qu'une nouvelle fuite vous concerne."), "radar",
                                      theme.SAFE, self.monitor_toggle))
        self.watch_list = QVBoxLayout()
        self.watch_list.setSpacing(6)
        mon.body.addLayout(self.watch_list)
        mb = QHBoxLayout()
        self.check_now = button(_("Vérifier maintenant"), "Ghost", "refresh", theme.TEXT,
                                on_click=self.run_monitor)
        mb.addWidget(self.check_now)
        mb.addStretch(1)
        mon.body.addLayout(mb)
        self.content.addWidget(mon)
        self.content.addStretch(1)
        core.history_changed.connect(lambda k: k == "leak" and self.load_watch())
        self.load_watch()

    # ---------------------------------------------------------------- checks
    def check_email(self) -> None:
        addr = self.email.text().strip()
        if not breach.valid_email(addr):
            self.state.setText(_("Adresse e-mail invalide."))
            return
        self.go_mail.setEnabled(False)
        self.state.setText(_("Recherche de l'adresse dans les fuites connues…"))
        self.core.run_async(lambda: self.core.check_email_leaks(addr),
                            lambda out, err: self._mail_done(addr, out, err))

    def _mail_done(self, addr, out, err) -> None:
        self.go_mail.setEnabled(True)
        if err:
            self.state.setText(_("Vérification impossible : {error}", error=err))
            return
        found, source = out
        self.state.setText(_("Source : {source}.", source=source))
        if found:
            self.show_breaches(
                _("Fuite de données détectée !"),
                _("Votre adresse {addr} apparaît dans {n} base(s) compromise(s).", addr=addr,
                  n=len(found)),
                found, theme.ORANGE)
        else:
            self.show_breaches(_("Aucune fuite connue"),
                               _("{addr} n'apparaît dans aucune fuite répertoriée par {source}.", addr=addr,
                                 source=source),
                               [], theme.SAFE)

    def check_service(self) -> None:
        svc = self.service.text().strip()
        if not breach.normalize_service(svc):
            self.state.setText(_("Saisissez un nom de domaine, par exemple linkedin.com."))
            return
        self.go_svc.setEnabled(False)
        self.state.setText(_("Consultation du catalogue des fuites…"))
        self.core.run_async(lambda: self.core.check_service_leaks(svc),
                            lambda out, err: self._svc_done(svc, out, err))

    def _svc_done(self, svc, found, err) -> None:
        self.go_svc.setEnabled(True)
        if err:
            self.state.setText(_("Vérification impossible : {error}", error=err))
            return
        domain = breach.normalize_service(svc)
        self.state.setText(_("Source : catalogue public Have I Been Pwned."))
        if found:
            self.show_breaches(_("Ce service a subi une fuite de données !"),
                               _("{domain} figure dans {n} fuite(s) vérifiée(s). Si vous aviez un compte à"
                                 " cette date, vos données ont pu être exposées.",
                                 domain=domain, n=len(found)),
                               found, theme.ORANGE)
        else:
            self.show_breaches(_("Aucune fuite connue"),
                               _("Aucune fuite répertoriée pour {domain}.", domain=domain), [],
                               theme.SAFE)

    def show_breaches(self, title: str, text: str, found: list[dict], color: str) -> None:
        clear_layout(self.result_head)
        head = QHBoxLayout()
        head.setSpacing(14)
        head.addWidget(IconTile("alert" if found else "check-circle", color, 50))
        col = QVBoxLayout()
        t = label(title)
        t.setFont(theme.serif(16))
        t.setStyleSheet(f"color: {color};")
        col.addWidget(t)
        col.addWidget(label(text, "Muted", wrap=True))
        head.addLayout(col, 1)
        self.result_head.addLayout(head)
        clear_layout(self.breaches)
        for b in found[:40]:
            self.breaches.addWidget(BreachCard(b))
        if not found:
            self.breaches.addWidget(EmptyState("shield-check", _("Rien à signaler"),
                                               _("Continuez à utiliser des mots de passe uniques.")))
        clear_layout(self.reco.body)
        rt = label(_("Recommandations"))
        rt.setFont(theme.serif(13))
        rt.setStyleSheet(f"color: {theme.ORANGE_LIGHT};")
        self.reco.body.addWidget(rt)
        for tip in breach.recommendations(found):
            row = QHBoxLayout()
            row.setSpacing(8)
            row.addWidget(IconTile("check-circle", theme.ORANGE, 22), 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(label(tip, "Muted", wrap=True), 1)
            self.reco.body.addLayout(row)
        self.result.show()

    # ------------------------------------------------------------- monitoring
    def watch(self, kind: str, value: str) -> None:
        value = value.strip().lower()
        if kind == "email" and not breach.valid_email(value):
            self.state.setText(_("Adresse e-mail invalide."))
            return
        if kind == "service":
            value = breach.normalize_service(value)
            if not value:
                self.state.setText(_("Nom de domaine invalide."))
                return
        self.core.db.add_watched_target(kind, value)
        self.state.setText(_("« {value} » est maintenant surveillé (vérification quotidienne).",
                             value=value))
        self.load_watch()
        self.run_monitor()

    def load_watch(self) -> None:
        clear_layout(self.watch_list)
        targets = self.core.db.watched_targets()
        if not targets:
            self.watch_list.addWidget(label(_("Aucune adresse ni service surveillé pour l'instant."
                                            " Utilisez « Surveiller » ci-dessus."), "Dim"))
        for t in targets:
            row = QHBoxLayout()
            row.setSpacing(10)
            row.addWidget(IconTile("mail" if t["kind"] == "email" else "globe", theme.PURPLE, 28))
            row.addWidget(label(t["value"], "H3"), 1)
            n = len(t["known"])
            row.addWidget(Pill(_("{n} fuite(s)", n=n) if n else _("Aucune fuite"),
                               "warning" if n else "protected"))
            row.addWidget(label(_("vérifié {when}", when=time_ago(t["last_checked"])), "Dim"))
            rm = button("", "LinkButton", "x", theme.TEXT_MUTED)
            rm.setToolTip(_("Ne plus surveiller"))
            rm.clicked.connect(lambda _=False, tid=t["id"], v=t["value"]: self.unwatch(tid, v))
            row.addWidget(rm)
            holder = QWidget()
            holder.setLayout(row)
            self.watch_list.addWidget(holder)

    def unwatch(self, tid: int, value: str) -> None:
        if confirm(self, _("Arrêter la surveillance"), _("Ne plus surveiller « {value} » ?", value=value),
                   _("Arrêter")):
            self.core.db.remove_watched_target(tid)
            self.load_watch()

    def run_monitor(self) -> None:
        self.check_now.setEnabled(False)
        self.core.run_async(lambda: self.core.run_leak_monitor(force=True), self._monitor_done)

    def _monitor_done(self, new, err) -> None:
        self.check_now.setEnabled(True)
        if err:
            info(self, _("Surveillance"), _("Vérification impossible : {error}", error=err),
                 error=True)
        self.load_watch()
