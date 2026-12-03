"""Data-leak monitoring.

* E-mail exposure: XposedOrNot public API (free, no key) or Have I Been Pwned
  when the user configures an HIBP API key.
* Service breaches: the public Have I Been Pwned breach catalogue (no key),
  matched against the domains of services the user says they use.

CyberWitch never asks for a password to perform these checks: only the e-mail
address (or the service domain) is sent to the chosen source.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from urllib.parse import quote

import requests

from ..config import NET_TIMEOUT, USER_AGENT
from ..i18n import _, language
from .domains import registrable_domain

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
CATALOG_TTL = 24 * 3600

DATA_CLASS_FR = {
    "email addresses": "Adresses e-mail",
    "passwords": "Mots de passe",
    "usernames": "Noms d'utilisateur",
    "names": "Noms",
    "phone numbers": "Numéros de téléphone",
    "physical addresses": "Adresses postales",
    "dates of birth": "Dates de naissance",
    "ip addresses": "Adresses IP",
    "credit cards": "Cartes bancaires",
    "partial credit card data": "Données partielles de carte bancaire",
    "bank account numbers": "Numéros de compte bancaire",
    "genders": "Genre",
    "geographic locations": "Localisation",
    "employers": "Employeurs",
    "job titles": "Postes occupés",
    "security questions and answers": "Questions de sécurité",
    "password hints": "Indices de mot de passe",
    "government issued ids": "Pièces d'identité",
    "social media profiles": "Profils de réseaux sociaux",
    "auth tokens": "Jetons d'authentification",
    "passport numbers": "Numéros de passeport",
    "purchases": "Achats",
    "device information": "Informations sur les appareils",
    "website activity": "Activité sur le site",
    "private messages": "Messages privés",
    "photos": "Photos",
    "income levels": "Revenus",
}


class BreachError(Exception):
    pass


def valid_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value.strip()))


def translate_classes(classes: list[str]) -> list[str]:
    """Breach data categories in the interface language (sources publish them in English)."""
    clean = [c.strip() for c in classes if c.strip()]
    if language() != "fr":
        return clean
    return [DATA_CLASS_FR.get(c.lower(), c) for c in clean]


def _has_passwords(classes: list[str]) -> bool:
    return any("password" in c.lower() or "mot de passe" in c.lower() or "mots de passe" in
               c.lower() for c in classes)


def check_email(address: str, hibp_key: str | None = None) -> tuple[list[dict], str]:
    """Return (breaches, source_name). Each breach: name, domain, date, classes, description."""
    address = address.strip().lower()
    if not valid_email(address):
        raise BreachError(_("Adresse e-mail invalide."))
    headers = {"User-Agent": USER_AGENT}
    try:
        if hibp_key:
            r = requests.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(address)}",
                params={"truncateResponse": "false"},
                headers={**headers, "hibp-api-key": hibp_key}, timeout=NET_TIMEOUT + 4)
            if r.status_code == 404:
                return [], "Have I Been Pwned"
            if r.status_code != 200:
                raise BreachError(_("{service} a répondu HTTP {code}.", service="Have I Been Pwned",
                                             code=r.status_code))
            out = []
            for b in r.json():
                out.append({
                    "name": b.get("Title") or b.get("Name"),
                    "domain": b.get("Domain") or "",
                    "date": b.get("BreachDate") or "",
                    "classes": b.get("DataClasses") or [],
                    "description": _strip_html(b.get("Description") or ""),
                    "verified": bool(b.get("IsVerified", True)),
                })
            return out, "Have I Been Pwned"

        r = requests.get("https://api.xposedornot.com/v1/breach-analytics",
                         params={"email": address}, headers=headers, timeout=NET_TIMEOUT + 9)
        if r.status_code == 404:
            return [], "XposedOrNot"
        if r.status_code == 429:
            raise BreachError(_("Trop de vérifications rapprochées : réessayez dans une minute."))
        if r.status_code != 200:
            raise BreachError(_("{service} a répondu HTTP {code}.", service="XposedOrNot",
                                 code=r.status_code))
        data = r.json()
    except requests.RequestException as exc:
        raise BreachError(_("Service injoignable : {error}", error=exc.__class__.__name__)) from exc
    except ValueError as exc:
        raise BreachError(_("Réponse invalide du service.")) from exc

    exposed = (data or {}).get("ExposedBreaches") or {}
    details = exposed.get("breaches_details") or []
    out = []
    for b in details:
        classes = [c for c in (b.get("xposed_data") or "").split(";") if c]
        out.append({
            "name": b.get("breach") or "?",
            "domain": b.get("domain") or "",
            "date": str(b.get("xposed_date") or ""),
            "classes": classes,
            "description": b.get("details") or "",
            "verified": str(b.get("verified", "")).lower() == "yes",
        })
    out.sort(key=lambda b: b["date"], reverse=True)
    return out, "XposedOrNot"


def _strip_html(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text)


class BreachCatalog:
    """Public HIBP breach catalogue, cached on disk for 24 h."""

    URL = "https://haveibeenpwned.com/api/v3/breaches"

    def __init__(self, cache_file: Path):
        self.cache_file = Path(cache_file)
        self._entries: list[dict] | None = None

    def load(self, force: bool = False) -> list[dict]:
        if self._entries is not None and not force:
            return self._entries
        fresh = self.cache_file.exists() and \
            time.time() - self.cache_file.stat().st_mtime < CATALOG_TTL
        if fresh and not force:
            try:
                self._entries = json.loads(self.cache_file.read_text("utf-8"))
                return self._entries
            except (OSError, ValueError):
                pass
        try:
            r = requests.get(self.URL, headers={"User-Agent": USER_AGENT},
                             timeout=NET_TIMEOUT + 14)
            r.raise_for_status()
            entries = r.json()
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps(entries), "utf-8")
            self._entries = entries
        except (requests.RequestException, ValueError) as exc:
            if self.cache_file.exists():
                self._entries = json.loads(self.cache_file.read_text("utf-8"))
            else:
                raise BreachError(_("Catalogue des fuites indisponible : {error}", error=exc)) from exc
        return self._entries

    def set_entries(self, entries: list[dict]) -> None:
        """Inject entries (used by tests)."""
        self._entries = entries

    def for_service(self, service: str) -> list[dict]:
        domain = normalize_service(service)
        if not domain:
            raise BreachError(_("Nom de domaine invalide (exemple : linkedin.com)."))
        out = []
        for b in self.load():
            bd = (b.get("Domain") or "").lower()
            if bd and (bd == domain or registrable_domain(bd) == domain):
                out.append({
                    "name": b.get("Title") or b.get("Name"),
                    "domain": bd,
                    "date": b.get("BreachDate") or "",
                    "classes": b.get("DataClasses") or [],
                    "description": _strip_html(b.get("Description") or ""),
                    "verified": bool(b.get("IsVerified", True)),
                    "pwn_count": b.get("PwnCount") or 0,
                })
        out.sort(key=lambda b: b["date"], reverse=True)
        return out


def normalize_service(service: str) -> str:
    s = service.strip().lower()
    s = re.sub(r"^[a-z]+://", "", s).split("/")[0].split("@")[-1]
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", s):
        return ""
    return registrable_domain(s)


def recommendations(breaches: list[dict]) -> list[str]:
    """Personalised, actionable advice."""
    if not breaches:
        return [_("Continuez à utiliser des mots de passe uniques et la double authentification.")]
    tips: list[str] = []
    pw = [b["name"] for b in breaches if _has_passwords(b.get("classes", []))]
    if pw:
        names = ", ".join(pw[:5]) + ("…" if len(pw) > 5 else "")
        tips.append(_("Changez dès maintenant le mot de passe des comptes concernés ({names}) et"
                      " de tout compte où vous réutilisiez ce mot de passe.", names=names))
    tips.append(_("Activez la double authentification (2FA) sur vos comptes importants :"
                  " messagerie, banque, réseaux sociaux."))
    tips.append(_("Utilisez un gestionnaire de mots de passe pour avoir un mot de passe unique"
                  " et robuste par site."))
    classes = " ".join(c.lower() for b in breaches for c in b.get("classes", []))
    if "phone" in classes or "téléphone" in classes:
        tips.append(_("Méfiez-vous des SMS et appels inattendus : votre numéro a pu être exposé"
                      " (risque de smishing)."))
    if "credit card" in classes or "bank" in classes or "carte" in classes:
        tips.append(_("Surveillez vos relevés bancaires et faites opposition au moindre"
                      " prélèvement inconnu."))
    if "address" in classes or "date" in classes or "birth" in classes:
        tips.append(_("Soyez vigilant face aux messages très personnalisés : vos informations"
                      " personnelles peuvent être utilisées pour vous tromper."))
    tips.append(_("Méfiez-vous des e-mails qui mentionnent ces fuites : les escrocs s'en servent"
                  " pour paraître crédibles."))
    return tips
