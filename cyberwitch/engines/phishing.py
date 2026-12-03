"""Phishing message analysis (e-mail, SMS, chat messages).

Accepts either plain pasted text or a full raw e-mail (.eml, with headers).
Reports the four families of indicators described in the CyberWitch brief:

* suspicious links,
* potentially spoofed senders,
* requests for sensitive data,
* manipulation attempts (urgency, fear, greed, authority...).

Every rule is transparent: the result lists the exact phrases or links that
triggered it. Detection rules understand both English and French messages.
CyberWitch never asks the user for any password.
"""
from __future__ import annotations

import email
import re
from email import policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Callable
from urllib.parse import urlsplit

from ..i18n import N_, _, language
from .common import ScanResult
from .domains import (
    BRANDS, FREE_MAIL_DOMAINS, GENERIC_BRANDS, is_official_for, lookalike_brand,
    registrable_domain,
)

CATEGORY_LABELS = {
    "links": N_("Liens suspects"),
    "sender": N_("Expéditeur potentiellement usurpé"),
    "sensitive": N_("Demandes de données sensibles"),
    "manipulation": N_("Tentatives de manipulation"),
    "attachments": N_("Pièces jointes"),
}

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'`\])}]+)""")

SENSITIVE_RULES: list[tuple[str, str, str]] = [
    ("high", N_("Demande de mot de passe"),
     r"\b(mot de passe|mots de passe|password|passcode|passwort|code secret|code pin|pin code)\b"),
    ("high", N_("Demande de code de sécurité"),
     r"\b(code de (v[ée]rification|confirmation|s[ée]curit[ée]|validation)|code (re[çc]u|envoy[ée]) par sms"
     r"|one[- ]time (code|password)|\botp\b|code 2fa|authentication code|verification code)\b"),
    ("high", N_("Demande de données bancaires"),
     r"\b(num[ée]ro de (votre )?carte|carte bancaire|card number|credit card|\bcvv\b|\bcvc\b"
     r"|cryptogramme|date d'expiration|expiry date|iban|\brib\b|coordonn[ée]es bancaires"
     r"|bank account|account number)\b"),
    ("medium", N_("Demande de pièce d'identité ou de données personnelles"),
     r"\b(pi[èe]ce d'identit[ée]|passeport|passport|num[ée]ro de s[ée]curit[ée] sociale"
     r"|social security|carte vitale|date de naissance|date of birth|selfie|photo de votre carte)\b"),
    ("medium", N_("Demande de connexion / vérification de compte"),
     r"\b(v[ée]rifie[rz]? (votre|ton) (compte|identit[ée])|confirme[rz]? (votre|ton) (compte|identit[ée]|adresse)"
     r"|mettre? [àa] jour (vos|tes) (informations|coordonn[ée]es|donn[ée]es)|verify your (account|identity)"
     r"|confirm your (account|identity|details)|update your (account|payment|billing|information)"
     r"|connectez[- ]vous|log ?in (here|now|to your account)|sign in to)\b"),
]

MANIPULATION_RULES: list[tuple[str, str, str]] = [
    ("urgency", N_("Urgence artificielle"),
     r"\b(urgent|imm[ée]diatement|sans d[ée]lai|dans les \d+ ?(h|heures|jours)|sous \d+ ?(h|heures)"
     r"|avant minuit|dernier (avis|rappel|avertissement)|derni[èe]re chance|expire (aujourd'hui|bient[ôo]t)"
     r"|act now|immediately|within \d+ hours|final (notice|warning|reminder)|expires? (today|soon)"
     r"|as soon as possible|asap)\b"),
    ("fear", N_("Menace ou peur"),
     r"\b(suspendu|suspension|bloqu[ée]|bloquage|blocage|ferm[ée]|d[ée]sactiv[ée]|r[ée]sili[ée]"
     r"|poursuites?|amende|p[ée]nalit[ée]|huissier|plainte|activit[ée] (suspecte|inhabituelle)"
     r"|suspended|locked|blocked|on hold|deactivated|closed|unusual activity|legal action|penalty"
     r"|unauthori[sz]ed)\b"),
    ("greed", N_("Promesse de gain ou de cadeau"),
     r"\b(f[ée]licitations|vous avez gagn[ée]|gagnant|cadeau|gratuit|remboursement|rembours[ée]"
     r"|h[ée]ritage|loterie|prime|bonus exceptionnel|you (have )?won|winner|prize|gift card"
     r"|free gift|refund|lottery|inheritance|crypto(monnaie)? offert)\b"),
    ("authority", N_("Usurpation d'autorité"),
     r"\b(service des imp[ôo]ts|direction g[ée]n[ée]rale|gendarmerie|police nationale|minist[èe]re"
     r"|tribunal|douane|assurance maladie|service client|support technique|[ée]quipe de s[ée]curit[ée]"
     r"|tax office|irs|customs|security team|it department|help ?desk|ceo|pdg|directeur)\b"),
    ("secrecy", N_("Demande de discrétion"),
     r"\b(confidentiel|ne (le )?dites? (rien|à personne)|gardez (ce|cela) (secret|pour vous)"
     r"|strictement priv[ée]|keep this (confidential|between us)|do not tell)\b"),
    ("generic", N_("Formule de politesse générique"),
     r"^\s*(cher client|ch[èe]re cliente|cher utilisateur|cher\(e\) client|bonjour client"
     r"|dear (customer|user|client|member|account holder)|valued customer)\b"),
    ("payment", N_("Demande de paiement inhabituelle"),
     r"\b(carte cadeau|gift cards?|bitcoin|crypto|western union|moneygram|virement urgent"
     r"|frais de (livraison|douane) de \d|pay(ez|er)? (les )?frais|wire transfer"
     r"|pay (the |a |your )?(small |outstanding )?(fees?|customs|charges?|shipping|delivery)"
     r"|(delivery|shipping|customs|redelivery) (fee|charge)s?)\b"),
]

MANIP_SEVERITY = {"urgency": "medium", "fear": "medium", "greed": "medium", "authority": "low",
                  "secrecy": "medium", "generic": "low", "payment": "medium"}


def category_label(key: str) -> str:
    return _(CATEGORY_LABELS[key]) if key in CATEGORY_LABELS else key


class _HtmlText(HTMLParser):
    """Extract visible text and (href, anchor text) pairs from HTML."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._anchor: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self._skip += 1
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor = []
        if tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._anchor).strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._anchor.append(data)


def _looks_like_email(raw: str) -> bool:
    head = raw.lstrip()[:3000]
    return bool(re.match(r"^[A-Za-z][A-Za-z0-9-]*:\s", head)) and \
        bool(re.search(r"(?mi)^(from|de|subject|objet|received|return-path|message-id):", head))


def _domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(" >") if "@" in addr else ""


class PhishingAnalyzer:
    def __init__(self, url_checker: Callable[[str], ScanResult] | None = None,
                 file_checker: Callable[[bytes, str], ScanResult] | None = None):
        self.url_checker = url_checker
        self.file_checker = file_checker

    def analyse(self, raw: str | bytes) -> ScanResult:
        if isinstance(raw, bytes):
            msg = email.message_from_bytes(raw, policy=policy.default)
            return self._analyse_email(msg)
        if _looks_like_email(raw):
            msg = email.message_from_string(raw, policy=policy.default)
            return self._analyse_email(msg)
        res = ScanResult(target="message")
        res.extra.update({"subject": "", "sender": "", "kind": "text"})
        text = raw
        links = [(u, "") for u in URL_RE.findall(text)]
        if "<a " in raw.lower() or "<html" in raw.lower():
            p = _HtmlText()
            p.feed(raw)
            text = "".join(p.text)
            links = p.links + links
        self._content(res, text, links)
        return self._finish(res)

    # ------------------------------------------------------------------ email
    def _analyse_email(self, msg) -> ScanResult:
        res = ScanResult(target="e-mail")
        subject = str(msg.get("Subject", "") or "")
        sender = str(msg.get("From", "") or "")
        res.extra.update({"subject": subject, "sender": sender, "kind": "email"})
        texts, links, attachments = [], [], []
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            disp = part.get_content_disposition()
            filename = part.get_filename()
            if disp == "attachment" or (filename and ctype not in ("text/plain", "text/html")):
                payload = part.get_payload(decode=True) or b""
                attachments.append((filename or "unnamed", payload))
                continue
            cte = str(part.get("Content-Transfer-Encoding", "") or "").lower()
            raw_payload = part.get_payload(decode=False)
            if isinstance(raw_payload, str) and cte not in ("base64", "quoted-printable") \
                    and not raw_payload.isascii():
                # pasted message (already decoded text): keep accents intact
                content = raw_payload
            else:
                try:
                    content = part.get_content()
                except (LookupError, ValueError):
                    payload = part.get_payload(decode=True) or b""
                    content = payload.decode("utf-8", "ignore")
            if not isinstance(content, str):
                continue
            if ctype == "text/html":
                p = _HtmlText()
                p.feed(content)
                texts.append("".join(p.text))
                links.extend(p.links)
            else:
                texts.append(content)
        text = subject + "\n" + "\n".join(texts)
        links.extend((u, "") for u in URL_RE.findall("\n".join(texts)))
        self._sender(res, msg)
        self._content(res, text, links)
        self._attachments(res, attachments)
        return self._finish(res)

    def _sender(self, res: ScanResult, msg) -> None:
        name, addr = parseaddr(str(msg.get("From", "") or ""))
        domain = _domain_of(addr)
        if not domain:
            return
        reg = registrable_domain(domain)
        display = (name or "").lower()

        # 1. display name embeds another e-mail address
        embedded = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", display)
        if embedded and _domain_of(embedded[0]) != domain:
            res.add("high", _("Adresse d'expéditeur maquillée"),
                    _("Le nom affiché « {name} » contient une autre adresse que l'adresse réelle"
                      " <{addr}>.", name=name, addr=addr), "sender")

        # 2. brand in display name but not sent from the brand's domain
        compact = re.sub(r"[\s\-_.]", "", display)
        for brand in BRANDS:
            word = re.search(rf"\b{re.escape(brand)}\b", display)
            glued = brand not in GENERIC_BRANDS and len(brand) >= 5 and brand in compact
            if word or glued:
                if not is_official_for(brand, domain):
                    res.add("high", _("Expéditeur se faisant passer pour « {brand} »",
                                      brand=brand),
                            _("Le message affiche « {name} » mais a été envoyé depuis"
                              " « {domain} », qui n'appartient pas à {brand}.",
                              name=name, domain=domain, brand=brand), "sender")
                break

        # 3. organisation name with a free webmail address
        if reg in FREE_MAIL_DOMAINS and re.search(
                r"\b(service|support|s[ée]curit[ée]|security|banque|bank|team|[ée]quipe|admin"
                r"|client|account|compte|livraison|delivery|impots|police|gouv)\b", display):
            res.add("medium", _("Organisation utilisant une messagerie gratuite"),
                    _("« {name} » écrit depuis une adresse {domain} : une entreprise utilise son"
                      " propre domaine.", name=name, domain=reg), "sender")

        # 4. look-alike sender domain
        look = lookalike_brand(domain)
        if look:
            res.add("high", _("Domaine d'expéditeur imitant « {official} »", official=look[1]),
                    _("« {domain} » ressemble au domaine officiel de {brand}.",
                      domain=domain, brand=look[0]), "sender")

        # 5. Reply-To / Return-Path mismatch
        reply = [a for _name, a in getaddresses([str(msg.get("Reply-To", "") or "")]) if a]
        if reply:
            rdom = _domain_of(reply[0])
            if rdom and registrable_domain(rdom) != reg:
                res.add("medium", _("Les réponses partent vers une autre adresse"),
                        _("Répondre enverra votre message à « {reply} » et non à l'expéditeur"
                          " affiché ({addr}).", reply=reply[0], addr=addr), "sender")
        _ret_name, ret = parseaddr(str(msg.get("Return-Path", "") or ""))
        rdom = _domain_of(ret)
        if rdom and registrable_domain(rdom) != reg and reg not in FREE_MAIL_DOMAINS:
            res.add("low", _("Adresse de retour différente"),
                    _("Le serveur d'envoi ({server}) ne correspond pas au domaine affiché.",
                      server=rdom), "sender")

        # 6. authentication results added by the receiving server
        auth = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
        auth_l = auth.lower()
        if re.search(r"dmarc=fail", auth_l):
            res.add("high", _("Échec de l'authentification DMARC"),
                    _("Le serveur de réception indique que ce message n'a pas été envoyé par le"
                      " domaine qu'il prétend représenter."), "sender")
        if re.search(r"spf=(fail|softfail)", auth_l):
            res.add("medium", _("Échec SPF"),
                    _("Le serveur expéditeur n'est pas autorisé par le domaine affiché."),
                    "sender")
        if re.search(r"dkim=fail", auth_l):
            res.add("medium", _("Signature DKIM invalide"),
                    _("Le message a pu être modifié ou falsifié."), "sender")
        if auth and re.search(r"(spf|dkim|dmarc)=pass", auth_l) and \
                not re.search(r"=(fail|softfail)", auth_l):
            res.add("info", _("Authentification de l'expéditeur réussie"),
                    _("SPF/DKIM/DMARC valides (cela ne garantit pas que le contenu soit"
                      " honnête)."), "sender")

    # ---------------------------------------------------------------- content
    def _content(self, res: ScanResult, text: str, links: list[tuple[str, str]]) -> None:
        norm = re.sub(r"\s+", " ", text)
        low = norm.lower()

        for severity, title, pattern in SENSITIVE_RULES:
            m = re.search(pattern, low, re.I)
            if m:
                res.add(severity, _(title),
                        _("Phrase relevée : « {quote} »", quote=_snippet(norm, m)), "sensitive")

        hits = []
        for key, title, pattern in MANIPULATION_RULES:
            flags = re.I | (re.M if key == "generic" else 0)
            m = re.search(pattern, text.lower() if key == "generic" else low, flags)
            if m:
                hits.append(key)
                source = text if key == "generic" else norm
                res.add(MANIP_SEVERITY[key], _(title),
                        _("Phrase relevée : « {quote} »", quote=_snippet(source, m)),
                        "manipulation")
        if len(hits) >= 3:
            res.add("medium", _("Plusieurs leviers psychologiques combinés"),
                    _("Le message cumule urgence, menace ou promesse : signature classique du"
                      " phishing."), "manipulation")

        self._links(res, links)

    def _links(self, res: ScanResult, links: list[tuple[str, str]]) -> None:
        seen, checked = set(), []
        for href, anchor in links:
            href = (href or "").strip()
            if href.lower().startswith("mailto:") or not href:
                continue
            if href.lower().startswith("www."):
                href = "http://" + href
            href = href.rstrip(".,;:!?)")
            if anchor:
                shown = URL_RE.search(anchor) or re.search(
                    r"\b([a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,})\b", anchor.lower())
                if shown and href.lower().startswith("http"):
                    try:
                        shown_text = shown.group(1)
                        shown_host = urlsplit(shown_text if "://" in shown_text
                                              else "http://" + shown_text).hostname or ""
                        real_host = urlsplit(href).hostname or ""
                    except ValueError:
                        shown_host = real_host = ""
                    if shown_host and real_host and \
                            registrable_domain(shown_host) != registrable_domain(real_host):
                        res.add("high", _("Lien trompeur"),
                                _("Le texte affiche « {shown} » mais le lien mène vers"
                                  " « {real} ».", shown=shown_host, real=real_host), "links")
            if href in seen or not href.lower().startswith(("http://", "https://")):
                continue
            seen.add(href)
            checked.append(href)
        res.extra["links"] = checked[:40]
        if not self.url_checker:
            return
        reported = 0
        for href in checked[:25]:
            r = self.url_checker(href)
            if r.verdict == "dangerous":
                res.add("high", _("Lien dangereux"),
                        f"{href[:120]} — " + ", ".join(r.top_reasons(2)), "links")
                reported += 1
            elif r.verdict == "suspicious":
                res.add("medium", _("Lien suspect"),
                        f"{href[:120]} — " + ", ".join(r.top_reasons(2)), "links")
                reported += 1
            if reported >= 6:
                break

    def _attachments(self, res: ScanResult, attachments: list[tuple[str, bytes]]) -> None:
        names = []
        for name, payload in attachments[:10]:
            names.append(name)
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if ext in ("html", "htm", "shtml", "svg"):
                res.add("medium", _("Pièce jointe HTML"),
                        _("« {name} » : les pages web en pièce jointe servent souvent de faux"
                          " formulaires de connexion.", name=name), "attachments")
            if self.file_checker and payload:
                r = self.file_checker(payload, name)
                for f in r.findings:
                    if f.severity in ("medium", "high", "critical"):
                        res.add(f.severity, _("{title} (pièce jointe {name})", title=f.title,
                                              name=name), f.detail, "attachments")
        res.extra["attachments"] = names

    @staticmethod
    def _finish(res: ScanResult) -> ScanResult:
        res.source(_("Règles anti-phishing"), "ok",
                   _("liens, expéditeur, données sensibles, manipulation"))
        res.finalize()
        cats: dict[str, list[dict]] = {k: [] for k in CATEGORY_LABELS}
        for f in res.findings:
            cats.setdefault(f.category, []).append(f.to_dict())
        res.extra["categories"] = cats
        return res


def _snippet(text: str, m: re.Match, width: int = 50) -> str:
    start = max(0, m.start() - width // 2)
    end = min(len(text), m.end() + width // 2)
    s = text[start:end].strip().replace("\n", " ")
    return ("…" if start > 0 else "") + s + ("…" if end < len(text) else "")


SAMPLE_PHISHING_FR = """From: "PayPal Service" <securite-paypal@paypa1-verification.com>
Reply-To: support@account-help.xyz
Subject: Votre compte a été suspendu - action requise
Content-Type: text/html; charset=utf-8

<p>Cher client,</p>
<p>Nous avons détecté une activité inhabituelle sur votre compte. Votre compte sera
<b>suspendu dans les 24 heures</b> si vous ne confirmez pas votre identité.</p>
<p>Cliquez ici pour vérifier votre compte : <a href="http://paypal.com.secure-login.verify-account.top/login">https://www.paypal.com/fr/signin</a></p>
<p>Vous devrez saisir votre mot de passe ainsi que le numéro de votre carte bancaire et son cryptogramme.</p>
<p>Le service sécurité PayPal</p>
"""

SAMPLE_PHISHING_EN = """From: "PayPal Service" <security-paypal@paypa1-verification.com>
Reply-To: support@account-help.xyz
Subject: Your account has been suspended - action required
Content-Type: text/html; charset=utf-8

<p>Dear customer,</p>
<p>We detected unusual activity on your account. Your account will be
<b>suspended within 24 hours</b> unless you confirm your identity.</p>
<p>Click here to verify your account: <a href="http://paypal.com.secure-login.verify-account.top/login">https://www.paypal.com/signin</a></p>
<p>You will need to enter your password as well as your credit card number and CVV.</p>
<p>PayPal Security Team</p>
"""

# kept for backwards compatibility (tests, tools)
SAMPLE_PHISHING = SAMPLE_PHISHING_FR


def sample_message() -> str:
    """Demo phishing e-mail in the current interface language."""
    return SAMPLE_PHISHING_FR if language() == "fr" else SAMPLE_PHISHING_EN
