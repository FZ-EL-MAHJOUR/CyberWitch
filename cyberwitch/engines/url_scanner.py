"""Website / URL analysis engine.

Combines transparent local heuristics (impersonation, typosquatting, IP hosts,
obfuscation, risky TLDs...) with threat intelligence (OpenPhish feed, and
Google Safe Browsing / VirusTotal / URLhaus when API keys are configured).
"""
from __future__ import annotations

import re
import threading
import time
import unicodedata
from typing import Callable
from urllib.parse import parse_qsl, unquote, urlsplit

from ..i18n import _, language
from . import threat_intel as ti
from .common import CLEAN, ScanResult
from .domains import (
    ABUSED_HOSTING, DANGEROUS_EXTENSIONS, SUSPICIOUS_TLDS, URL_SHORTENERS, brand_mentions,
    is_ip_host, is_reputable, lookalike_brand, platform_of, registrable_domain, tld,
)

SENSITIVE_PATH_WORDS = {
    "login", "log-in", "signin", "sign-in", "logon", "verify", "verification", "account",
    "update", "secure", "security", "banking", "password", "passwd", "wallet", "confirm",
    "webscr", "suspend", "suspended", "unlock", "recover", "recovery", "billing", "payment",
    "invoice", "authenticate", "auth", "validate", "connexion", "identifiant", "compte",
    "securite", "facture", "paiement", "remboursement", "colis", "livraison", "seed",
}

CACHE_TTL = 15 * 60


def _clean_input(raw: str) -> str:
    raw = raw.strip().strip("<>\"'")
    raw = "".join(ch for ch in raw if ch.isprintable())
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:", raw):
        raw = "http://" + raw
    return raw


class UrlScanner:
    """Thread-safe URL analyser with a small result cache."""

    def __init__(self, feed: ti.FeedStore | None = None,
                 keys: Callable[[], dict] | None = None):
        self.feed = feed
        self.keys = keys or (lambda: {})
        self._cache: dict[str, tuple[float, ScanResult]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ API
    def scan(self, raw_url: str, online: bool = True, use_cache: bool = True) -> ScanResult:
        url = _clean_input(raw_url)
        cache_key = f"{language()}|{online}|{url}"  # explanations are language specific
        if use_cache:
            with self._lock:
                hit = self._cache.get(cache_key)
                if hit and time.time() - hit[0] < CACHE_TTL:
                    return hit[1]
        result = self._scan(url, online)
        with self._lock:
            if len(self._cache) > 2000:
                self._cache.clear()
            self._cache[cache_key] = (time.time(), result)
        return result

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    # ------------------------------------------------------------- analysis
    def _scan(self, url: str, online: bool) -> ScanResult:
        res = ScanResult(target=url)
        heuristics = _("Analyse heuristique")
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower().rstrip(".")
            port = parts.port
        except ValueError:
            res.add("medium", _("Adresse mal formée"),
                    _("L'adresse ne respecte pas le format d'une URL valide."))
            res.source(heuristics, "ok")
            return res.finalize(analysed=False)

        scheme = parts.scheme.lower()
        res.extra.update({"host": host, "scheme": scheme})

        if scheme in ("javascript", "vbscript"):
            res.add("high", _("Lien contenant du code"),
                    _("Un lien « javascript: » exécute du code au lieu d'ouvrir une page."), "url")
            res.source(heuristics, "ok")
            return res.finalize()
        if scheme == "data":
            res.add("high", _("Page cachée dans le lien (data:)"),
                    _("Les liens « data: » embarquent une page entière, technique utilisée pour"
                      " contourner les filtres anti-phishing."), "url")
            res.source(heuristics, "ok")
            return res.finalize()
        if scheme not in ("http", "https") or not host or "." not in host and not is_ip_host(host):
            res.add("info", _("Adresse non vérifiable"),
                    _("Seules les adresses web (http/https) avec un nom de domaine sont"
                      " analysées."))
            res.source(heuristics, "skipped", _("schéma non web"))
            return res.finalize(analysed=False)

        self._heuristics(res, url, parts, host, scheme, port)
        res.source(heuristics, "ok", _("règles locales CyberWitch"))
        self._feeds(res, url)
        if online:
            self._online(res, url)

        reputable = is_reputable(host)
        res.extra["reputable"] = reputable
        res.finalize()
        if reputable and res.verdict != CLEAN and not any(
                f.category == "intel" and f.severity in ("high", "critical") for f in res.findings):
            # Well-known domain with only weak heuristic signals: downgrade them.
            for f in res.findings:
                if f.severity in ("low", "medium") and f.category != "intel":
                    f.severity = "info"
            res.finalize()
        if reputable and res.verdict == CLEAN:
            res.add("info", _("Domaine réputé"),
                    _("{domain} est un domaine connu.", domain=registrable_domain(host)))
        return res

    # ----------------------------------------------------------- heuristics
    def _heuristics(self, res: ScanResult, url: str, parts, host: str, scheme: str,
                    port: int | None) -> None:
        reg = registrable_domain(host)
        netloc = parts.netloc

        if "@" in netloc:
            res.add("high", _("Identifiants cachés dans l'adresse"),
                    _("Le symbole « @ » masque la vraie destination : le navigateur ira sur"
                      " « {host} » et non sur le texte placé avant.", host=host), "url")

        if is_ip_host(host):
            res.add("high", _("Adresse IP au lieu d'un nom de domaine"),
                    _("Les sites légitimes utilisent un nom de domaine ; une adresse IP brute sert"
                      " souvent à héberger des pages piégées."), "url")

        if host.startswith("xn--") or ".xn--" in host:
            try:
                decoded = host.encode("ascii").decode("idna")
            except UnicodeError:
                decoded = host
            mixed = _mixed_scripts(decoded)
            detail = _("Le domaine s'affiche « {decoded} ».", decoded=decoded) + " " + (
                _("Il mélange des alphabets différents : technique d'usurpation visuelle.")
                if mixed else _("Vérifiez qu'il ne s'agit pas d'une imitation visuelle."))
            res.add("high" if mixed else "medium", _("Domaine internationalisé (punycode)"),
                    detail, "url")

        for brand in brand_mentions(host):
            res.add("high", _("Usurpation possible de la marque « {brand} »", brand=brand),
                    _("Le nom « {brand} » apparaît dans « {host} », mais ce n'est pas un domaine"
                      " officiel de {brand}. Le vrai propriétaire du site est « {reg} ».",
                      brand=brand, host=host, reg=reg), "impersonation")
            break

        look = lookalike_brand(host)
        if look:
            brand, official = look
            res.add("high", _("Domaine imitant « {official} »", official=official),
                    _("« {reg} » ressemble fortement au domaine officiel de {brand}"
                      " (typosquatting).", reg=reg, brand=brand), "impersonation")

        platform = platform_of(host)
        if platform and platform in ABUSED_HOSTING:
            sev = "medium" if (brand_mentions(host) or look or _has_sensitive(url)) else "low"
            res.add(sev, _("Hébergement gratuit souvent détourné"),
                    _("Le site est hébergé sur « {platform} », un service gratuit fréquemment"
                      " utilisé pour des pages de phishing éphémères.", platform=platform), "url")

        if reg in URL_SHORTENERS or host in URL_SHORTENERS:
            res.add("low", _("Lien raccourci"),
                    _("La destination réelle est cachée derrière un raccourcisseur d'URL."), "url")

        top = tld(host)
        if top in SUSPICIOUS_TLDS:
            res.add("low", _("Extension de domaine à risque (.{tld})", tld=top),
                    _("Les domaines en .{tld} sont très souvent utilisés dans des campagnes"
                      " malveillantes.", tld=top), "url")

        labels = host.split(".")
        if len(labels) >= 5:
            res.add("low", _("Nombre inhabituel de sous-domaines"),
                    _("Un nom de domaine très long et imbriqué peut cacher le vrai propriétaire."),
                    "url")
        if reg.count("-") >= 3 or len(host) > 60:
            res.add("low", _("Nom de domaine inhabituellement long ou découpé"),
                    _("Les domaines générés automatiquement sont typiques des sites piégés."),
                    "url")

        if port and port not in (80, 443, 8080, 8443):
            res.add("low", _("Port réseau inhabituel ({port})", port=port),
                    _("Les sites grand public n'utilisent pas ce port."), "url")

        sensitive = _has_sensitive(url)
        if scheme == "http":
            if sensitive:
                res.add("medium", _("Page sensible sans chiffrement"),
                        _("La page semble demander des informations mais n'utilise pas HTTPS :"
                          " les données circulent en clair."), "url")
            else:
                res.add("low", _("Connexion non chiffrée (HTTP)"),
                        _("Les échanges avec ce site ne sont pas protégés par HTTPS."), "url")
        if sensitive and (brand_mentions(host) or look or is_ip_host(host)
                          or (platform and platform in ABUSED_HOSTING)):
            res.add("medium", _("Page de connexion ou de paiement suspecte"),
                    _("L'adresse contient des mots comme « {word} » sur un domaine non"
                      " officiel.", word=sensitive), "url")

        path = unquote(parts.path or "").lower()
        ext = path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""
        if ext in DANGEROUS_EXTENSIONS and ext not in ("com", "url"):
            res.add("medium", _("Téléchargement direct d'un fichier .{ext}", ext=ext),
                    _("Ce lien télécharge un programme ou script qui peut s'exécuter sur"
                      " votre ordinateur."), "download")

        for key, value in parse_qsl(parts.query, keep_blank_values=True):
            v = unquote(value)
            if re.match(r"^(https?:)?//", v) and key.lower() in (
                    "url", "u", "redirect", "redirect_uri", "next", "dest", "destination",
                    "goto", "target", "link", "out", "r"):
                try:
                    target_host = (urlsplit(v if v.startswith("http") else "http:" + v)
                                   .hostname or "")
                except ValueError:
                    target_host = ""
                if target_host and registrable_domain(target_host) != reg:
                    res.add("low", _("Redirection vers un autre site"),
                            _("Le lien renvoie automatiquement vers « {host} ».",
                              host=target_host), "url")
                break

        if "//" in (parts.path or "")[1:]:
            res.add("low", _("Chemin d'adresse obfusqué"),
                    _("La présence de « // » dans le chemin est utilisée pour tromper la"
                      " lecture."), "url")

        if url.count("%") > 12:
            res.add("low", _("Adresse fortement encodée"),
                    _("Beaucoup de caractères encodés rendent l'adresse illisible."), "url")

    # ---------------------------------------------------------------- intel
    def _feeds(self, res: ScanResult, url: str) -> None:
        if not self.feed:
            return
        name = _("Flux OpenPhish")
        if self.feed.size == 0:
            res.source(name, "skipped", _("flux non encore téléchargé"))
            return
        match = self.feed.lookup(url)
        known = _("{n} URL connues", n=self.feed.size)
        if match == "url":
            res.add("critical", _("Site de phishing signalé (OpenPhish)"),
                    _("Cette adresse figure dans la liste des sites de phishing actifs."),
                    "intel")
            res.source(name, "hit", known)
        elif match == "host":
            res.add("high", _("Domaine signalé pour phishing (OpenPhish)"),
                    _("D'autres pages de ce domaine sont répertoriées comme phishing actif."),
                    "intel")
            res.source(name, "hit", known)
        else:
            res.source(name, "ok", known)

    def _online(self, res: ScanResult, url: str) -> None:
        keys = self.keys() or {}
        no_key = _("clé API non configurée")
        gsb = keys.get("gsb")
        if gsb:
            try:
                out = ti.google_safe_browsing(url, gsb)
                if out["match"]:
                    res.add("critical", _("Signalé par Google Safe Browsing"),
                            _("Menaces : {list}", list=", ".join(out["threats"])), "intel")
                    res.source("Google Safe Browsing", "hit", ", ".join(out["threats"]))
                else:
                    res.source("Google Safe Browsing", "ok", _("aucune correspondance"))
            except ti.IntelError as exc:
                res.source("Google Safe Browsing", "error", str(exc))
        else:
            res.source("Google Safe Browsing", "skipped", no_key)

        vt = keys.get("vt")
        if vt:
            try:
                out = ti.virustotal_url(url, vt)
                if not out["known"]:
                    res.source("VirusTotal", "ok", _("URL jamais analysée"))
                else:
                    mal, sus = out["malicious"], out["suspicious"]
                    if mal >= 2:
                        res.add("critical", _("{n} moteurs VirusTotal signalent ce site", n=mal),
                                _("Plusieurs éditeurs de sécurité classent ce site comme"
                                  " malveillant."), "intel")
                        res.source("VirusTotal", "hit", _("{n} détections", n=mal))
                    elif mal == 1 or sus >= 2:
                        res.add("medium", _("Signalement isolé sur VirusTotal"),
                                _("{mal} moteur(s) malveillant, {sus} suspect(s).",
                                  mal=mal, sus=sus), "intel")
                        res.source("VirusTotal", "hit", _("{n} signalements", n=mal + sus))
                    else:
                        res.source("VirusTotal", "ok", _("aucune détection"))
            except ti.IntelError as exc:
                res.source("VirusTotal", "error", str(exc))
        else:
            res.source("VirusTotal", "skipped", no_key)

        abuse = keys.get("abusech")
        if abuse:
            try:
                out = ti.urlhaus_lookup(url, abuse)
                if out["match"]:
                    res.add("critical", _("Site de distribution de malware (URLhaus)"),
                            _("Menace : {threat}.", threat=out.get("threat") or "malware"),
                            "intel")
                    res.source("URLhaus", "hit", out.get("threat", ""))
                else:
                    res.source("URLhaus", "ok", _("aucune correspondance"))
            except ti.IntelError as exc:
                res.source("URLhaus", "error", str(exc))


def _has_sensitive(url: str) -> str:
    low = unquote(url).lower()
    try:
        parts = urlsplit(low)
        haystack = f"{parts.hostname or ''} {parts.path} {parts.query}"
    except ValueError:
        haystack = low
    tokens = set(re.split(r"[^a-z0-9\-]+", haystack))
    for word in sorted(SENSITIVE_PATH_WORDS):
        if word in tokens:
            return word
    return ""


def _mixed_scripts(text: str) -> bool:
    scripts = set()
    for ch in text:
        if ch in ".-" or ch.isdigit():
            continue
        try:
            name = unicodedata.name(ch)
        except ValueError:
            continue
        scripts.add(name.split(" ")[0])
    return len(scripts) > 1 or any(s in ("CYRILLIC", "GREEK") for s in scripts)
