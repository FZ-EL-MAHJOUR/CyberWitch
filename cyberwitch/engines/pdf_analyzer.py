"""PDF threat analysis.

A PDF is *not* considered dangerous just because it contains forms, links or
unusual content. Only real threat indicators raise the risk level:
automatic JavaScript, launch actions, embedded executables, known exploit
techniques, obfuscated keywords and links to malicious sites.

Compressed object streams are inflated so keywords hidden inside them are
found too.
"""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field

from ..i18n import _
from .common import ScanResult
from .domains import DANGEROUS_EXTENSIONS

MAX_INFLATED = 40 * 1024 * 1024
MAX_STREAMS = 4000

KEYWORDS = {
    "/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/EmbeddedFiles",
    "/RichMedia", "/XFA", "/URI", "/SubmitForm", "/GoToR", "/GoToE", "/ImportData",
    "/Encrypt", "/ObjStm", "/AcroForm",
}

# JavaScript constructs used by known PDF exploits (CVE-2008-2992, CVE-2009-0927,
# CVE-2009-4324, CVE-2010-0188...) and by heap-spray shellcode loaders.
EXPLOIT_PATTERNS = [
    (re.compile(rb"util\s*\.\s*printf", re.I), "util.printf (CVE-2008-2992)"),
    (re.compile(rb"Collab\s*\.\s*(getIcon|collectEmailInfo)", re.I),
     "Collab.getIcon / collectEmailInfo (CVE-2009-0927 / CVE-2007-5659)"),
    (re.compile(rb"media\s*\.\s*newPlayer", re.I), "media.newPlayer (CVE-2009-4324)"),
    (re.compile(rb"spell\s*\.\s*customDictionaryOpen", re.I),
     "spell.customDictionaryOpen (CVE-2009-1493)"),
    (re.compile(rb"getAnnots\s*\(", re.I), "getAnnots (CVE-2009-1492)"),
    (re.compile(rb"unescape\s*\(\s*[\"']%u[0-9a-f]{4}", re.I), "shellcode %u (heap spray)"),
]
OBFUSCATION_PATTERNS = [
    re.compile(rb"eval\s*\("),
    re.compile(rb"String\s*\.\s*fromCharCode\s*\("),
    re.compile(rb"unescape\s*\("),
    re.compile(rb"\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){30,}", re.I),
]

_NAME_RE = re.compile(rb"/[A-Za-z0-9#]{1,40}")
_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)
_URI_RE = re.compile(rb"/URI\s*\((.*?)(?<!\\)\)", re.S)
_FILENAME_RE = re.compile(rb"/(?:F|UF)\s*\((.*?)(?<!\\)\)", re.S)


@dataclass
class PdfReport:
    keywords: dict[str, int] = field(default_factory=dict)
    obfuscated: set[str] = field(default_factory=set)
    uris: list[str] = field(default_factory=list)
    embedded_names: list[str] = field(default_factory=list)
    exploits: list[str] = field(default_factory=list)
    obfuscated_js: bool = False
    streams_inflated: int = 0


def _decode_name(raw: bytes) -> str:
    def repl(m: re.Match) -> bytes:
        return bytes([int(m.group(1), 16)])

    return re.sub(rb"#([0-9A-Fa-f]{2})", repl, raw).decode("latin-1")


def _pdf_string(raw: bytes) -> str:
    s = raw.replace(rb"\(", b"(").replace(rb"\)", b")").replace(rb"\\", b"\\")
    if s.startswith(b"\xfe\xff"):
        try:
            return s[2:].decode("utf-16-be", "ignore")
        except UnicodeDecodeError:
            pass
    return s.decode("latin-1", "ignore")


def _inflate_streams(data: bytes) -> list[bytes]:
    out: list[bytes] = []
    total = 0
    for i, m in enumerate(_STREAM_RE.finditer(data)):
        if i >= MAX_STREAMS or total > MAX_INFLATED:
            break
        raw = m.group(1)
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                d = zlib.decompressobj(wbits)
                chunk = d.decompress(raw, MAX_INFLATED - total)
                if chunk:
                    out.append(chunk)
                    total += len(chunk)
                break
            except zlib.error:
                continue
    return out


def inspect_pdf(data: bytes) -> PdfReport:
    report = PdfReport()
    blobs = [data]
    inflated = _inflate_streams(data)
    report.streams_inflated = len(inflated)
    blobs.extend(inflated)

    for blob in blobs:
        for m in _NAME_RE.finditer(blob):
            raw = m.group(0)
            name = _decode_name(raw)
            if name in KEYWORDS:
                report.keywords[name] = report.keywords.get(name, 0) + 1
                if b"#" in raw:
                    report.obfuscated.add(name)
        for m in _URI_RE.finditer(blob):
            uri = _pdf_string(m.group(1)).strip()
            if uri and uri not in report.uris and len(report.uris) < 200:
                report.uris.append(uri)
        for pattern, label in EXPLOIT_PATTERNS:
            if label not in report.exploits and pattern.search(blob):
                report.exploits.append(label)
        if not report.obfuscated_js and sum(bool(p.search(blob)) for p in OBFUSCATION_PATTERNS) >= 2:
            report.obfuscated_js = True

    if report.keywords.get("/EmbeddedFile") or report.keywords.get("/EmbeddedFiles"):
        for blob in blobs:
            for m in _FILENAME_RE.finditer(blob):
                name = _pdf_string(m.group(1)).strip()
                if name and "." in name and name not in report.embedded_names:
                    report.embedded_names.append(name)
    return report


def analyse_pdf(data: bytes, res: ScanResult, url_checker=None) -> PdfReport:
    """Add PDF-specific findings to *res*. ``url_checker(url) -> ScanResult`` is optional."""
    rep = inspect_pdf(data)
    k = rep.keywords
    has_js = bool(k.get("/JavaScript") or k.get("/JS"))
    auto = bool(k.get("/OpenAction") or k.get("/AA"))
    res.extra["pdf"] = {
        "keywords": k, "uris": rep.uris[:50], "embedded": rep.embedded_names,
        "streams_inflated": rep.streams_inflated,
    }

    if has_js and auto:
        res.add("high", _("JavaScript exécuté automatiquement à l'ouverture"),
                _("Le document lance du code dès son ouverture (/OpenAction ou /AA +"
                  " /JavaScript), un mécanisme typique des PDF piégés."), "pdf")
    elif has_js:
        res.add("medium", _("Le document contient du JavaScript"),
                _("Du code JavaScript est présent. C'est rare dans un document ordinaire."), "pdf")

    if k.get("/Launch"):
        res.add("high", _("Action « Launch » : peut lancer un programme"),
                _("Le PDF contient une action capable d'exécuter une commande ou un fichier sur"
                  " l'ordinateur."), "pdf")

    if rep.exploits:
        res.add("critical", _("Technique d'exploitation connue détectée"),
                _("Code JavaScript correspondant à des failles connues des lecteurs PDF :"
                  " {list}.", list="; ".join(rep.exploits)), "pdf")
    elif has_js and rep.obfuscated_js:
        res.add("high", _("JavaScript obfusqué"),
                _("Le code est volontairement rendu illisible (eval, fromCharCode,"
                  " unescape...), une technique d'évasion courante."), "pdf")

    if rep.obfuscated:
        res.add("high", _("Mots-clés PDF dissimulés"),
                _("Des commandes sensibles sont encodées pour échapper aux antivirus :"
                  " {list}.", list=", ".join(sorted(rep.obfuscated))), "pdf")

    if k.get("/EmbeddedFile") or k.get("/EmbeddedFiles"):
        bad = [n for n in rep.embedded_names
               if n.rsplit(".", 1)[-1].lower() in DANGEROUS_EXTENSIONS]
        if bad:
            res.add("critical", _("Programme caché à l'intérieur du PDF"),
                    _("Fichier(s) exécutable(s) intégré(s) : {list}.", list=", ".join(bad[:5])),
                    "pdf")
        else:
            names = ", ".join(rep.embedded_names[:5]) or _("nom inconnu")
            res.add("medium" if (has_js or k.get("/Launch")) else "low",
                    _("Fichier joint à l'intérieur du PDF"),
                    _("Pièce(s) jointe(s) intégrée(s) : {list}.", list=names), "pdf")

    if k.get("/RichMedia"):
        res.add("medium", _("Contenu multimédia actif (RichMedia/Flash)"),
                _("Ce type de contenu a été la source de nombreuses failles."), "pdf")
    if k.get("/GoToE") or k.get("/GoToR") or k.get("/ImportData"):
        res.add("low", _("Ouverture d'un document externe"),
                _("Le PDF peut ouvrir ou importer d'autres fichiers."), "pdf")
    if k.get("/SubmitForm") and has_js:
        res.add("low", _("Envoi automatique de formulaire"),
                _("Le document peut transmettre les données saisies à un serveur."), "pdf")

    if url_checker and rep.uris:
        flagged = 0
        for uri in rep.uris[:25]:
            if not uri.lower().startswith(("http://", "https://", "www.")):
                continue
            r = url_checker(uri)
            if r.verdict == "dangerous":
                res.add("high", _("Lien vers un site dangereux"),
                        f"{uri} — {', '.join(r.top_reasons(2))}", "links")
                flagged += 1
            elif r.verdict == "suspicious":
                res.add("medium", _("Lien vers un site suspect"),
                        f"{uri} — {', '.join(r.top_reasons(2))}", "links")
                flagged += 1
            if flagged >= 5:
                break

    if k.get("/AcroForm") or k.get("/XFA") or k.get("/URI"):
        res.add("info", _("Éléments courants"),
                _("Formulaires et liens sont fréquents dans les PDF légitimes et ne sont pas"
                  " considérés comme dangereux en eux-mêmes."), "pdf")
    return rep
