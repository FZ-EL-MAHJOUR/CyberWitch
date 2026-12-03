"""File analysis engine (manual scans and the downloads guardian).

Layers, from cheapest to strongest:

1. Identity: size, SHA-256, real type from magic bytes, risky names
   (double extension, right-to-left override, type/extension mismatch).
2. Content analysis: PDF (see pdf_analyzer), Office macros & remote
   templates, archives, scripts, shortcuts, HTML smuggling, EICAR test file.
3. Origin: Windows "Mark of the Web" (which site the file came from).
4. Antivirus engines: Microsoft Defender (local, no upload), and optionally
   VirusTotal / MalwareBazaar hash lookups when API keys are configured.

No file content ever leaves the computer unless the user explicitly asks to
upload it to VirusTotal.
"""
from __future__ import annotations

import hashlib
import io
import math
import os
import re
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path
from typing import Callable

from ..i18n import N_, _
from . import threat_intel as ti
from .common import ScanResult
from .domains import DANGEROUS_EXTENSIONS, DOCUMENT_EXTENSIONS
from .pdf_analyzer import analyse_pdf

MAX_CONTENT_BYTES = 100 * 1024 * 1024  # deep analysis limit
MAX_ARCHIVE_MEMBER = 25 * 1024 * 1024
RTLO = "\u202e"

# The EICAR antivirus test file, assembled at runtime so that this source file
# itself is not detected by antivirus software.
_EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-" + "TEST-FILE!$H+H*").encode()
KNOWN_BAD_SHA256 = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File",
    "2546dcffc5ad854d4ddc64fbf056871cd5a00f2471cb7a5bfd4ac23b6e9eedad": "EICAR-Test-File (zip)",
}

SCRIPT_PATTERNS = [
    (re.compile(r"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}", re.I),
     N_("PowerShell avec commande encodée")),
    (re.compile(r"\b(IEX|Invoke-Expression)\b", re.I), N_("exécution dynamique de code (IEX)")),
    (re.compile(r"DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient|"
                r"Start-BitsTransfer|bitsadmin", re.I), N_("téléchargement d'un programme")),
    (re.compile(r"FromBase64String|certutil(\.exe)?\s+-decode", re.I), N_("décodage de charge cachée")),
    (re.compile(r"WScript\.Shell|Shell\.Application|ActiveXObject", re.I),
     N_("contrôle du système via WScript/ActiveX")),
    (re.compile(r"\b(mshta|regsvr32|rundll32|wmic)\b", re.I), N_("outil système détourné (LOLBin)")),
    (re.compile(r"Set-MpPreference|DisableRealtimeMonitoring|Add-MpPreference\s+-Exclusion",
                re.I), N_("tentative de désactiver l'antivirus")),
    (re.compile(r"schtasks\s+/create|CurrentVersion\\Run", re.I), N_("installation au démarrage")),
    (re.compile(r"vssadmin\s+delete|wbadmin\s+delete|bcdedit", re.I),
     N_("suppression des sauvegardes (rançongiciel)")),
]

VBA_AUTOEXEC = ["AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open", "AutoExec",
                "Document_Close", "Auto_Close", "Workbook_Activate", "Document_New"]
VBA_SUSPICIOUS = ["Shell", "WScript.Shell", "CreateObject", "URLDownloadToFile", "XMLHTTP",
                  "ADODB.Stream", "PowerShell", "cmd.exe", "CallByName", "Environ",
                  "ExecuteExcel4Macro", "MacScript", "Kill ", "SaveToFile", "RegWrite"]

ScanHook = Callable[[str], ScanResult]


def sha256_file(path: str | Path, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def detect_type(head: bytes, name: str = "") -> str:
    """Identify a file from its first bytes."""
    if head.startswith(b"MZ"):
        return "exe"
    if head.startswith(b"%PDF") or b"%PDF-" in head[:1024]:
        return "pdf"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if head.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith((b"Rar!\x1a\x07",)):
        return "rar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"{\\rtf"):
        return "rtf"
    if len(head) > 0x8006 and head[0x8001:0x8006] == b"CD001":
        return "iso"
    if head.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"RIFF")):
        return "image/media"
    sniff = head[:512].lstrip().lower()
    if sniff.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script", b"<svg",
                         b"<?xml", b"<form", b"<meta", b"<iframe", b"<div", b"<input")):
        return "html" if b"<svg" not in sniff[:200] else "svg"
    try:
        head[:4096].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


# --------------------------------------------------------------------------
# MS-OVBA decompression (VBA macro source code is stored compressed)
# --------------------------------------------------------------------------

def _ovba_decompress(data: bytes, start: int) -> bytes:
    if start >= len(data) or data[start] != 1:
        return b""
    out = bytearray()
    pos = start + 1
    while pos + 2 <= len(data):
        header = data[pos] | (data[pos + 1] << 8)
        size = (header & 0x0FFF) + 3
        compressed = header & 0x8000
        chunk_end = min(len(data), pos + size)
        pos += 2
        if not compressed:
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        chunk_start = len(out)
        while pos < chunk_end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= chunk_end:
                    break
                if not flags & (1 << bit):
                    out.append(data[pos])
                    pos += 1
                else:
                    if pos + 1 >= len(data):
                        return bytes(out)
                    token = data[pos] | (data[pos + 1] << 8)
                    pos += 2
                    dec = len(out) - chunk_start
                    bit_count = max(4, (dec - 1).bit_length()) if dec > 1 else 4
                    bit_count = min(bit_count, 12)
                    length_mask = 0xFFFF >> bit_count
                    offset = (token >> (16 - bit_count)) + 1
                    length = (token & length_mask) + 3
                    if offset > len(out) - chunk_start or offset <= 0:
                        return bytes(out)
                    for _i in range(length):
                        out.append(out[-offset])
        if len(out) > 8 * 1024 * 1024:
            break
    return bytes(out)


def extract_vba_text(blob: bytes) -> str:
    """Best-effort recovery of VBA source code from an OLE container / vbaProject.bin."""
    pieces = []
    for m in re.finditer(rb"\x00Attribut", blob):
        start = m.start() - 3
        if start >= 0 and blob[start] == 1:
            code = _ovba_decompress(blob, start)
            if code:
                pieces.append(code.decode("latin-1", "ignore"))
        if len(pieces) > 50:
            break
    pieces.append(blob.decode("latin-1", "ignore"))
    return "\n".join(pieces)


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

class FileScanner:
    def __init__(self, url_checker: ScanHook | None = None,
                 keys: Callable[[], dict] | None = None,
                 options: Callable[[], dict] | None = None):
        self.url_checker = url_checker
        self.keys = keys or (lambda: {})
        self.options = options or (lambda: {})

    # ------------------------------------------------------------- public
    def scan(self, path: str | Path, online: bool = True) -> ScanResult:
        path = Path(path)
        res = ScanResult(target=str(path))
        res.extra["name"] = path.name
        if not path.exists():
            res.add("info", _("Fichier introuvable"),
                    _("Le fichier a été supprimé ou déplacé avant l'analyse (il a peut-être été"
                      " bloqué par l'antivirus du système)."))
            res.extra.update({"size": None, "sha256": None, "type": "absent"})
            return res.finalize(analysed=False)
        try:
            size = path.stat().st_size
            sha = sha256_file(path)
            with open(path, "rb") as fh:
                data = fh.read(MAX_CONTENT_BYTES)
        except PermissionError:
            res.add("info", _("Accès refusé au fichier"),
                    _("Le fichier est verrouillé (il est peut-être bloqué par l'antivirus)."))
            res.extra.update({"size": None, "sha256": None, "type": "locked"})
            return res.finalize(analysed=False)
        except OSError as exc:
            res.add("info", _("Lecture impossible"), str(exc))
            res.extra.update({"size": None, "sha256": None, "type": "unreadable"})
            return res.finalize(analysed=False)

        res.extra.update({"size": size, "sha256": sha})
        self.analyse_bytes(data, path.name, res, sha=sha, truncated=size > len(data))
        self._mark_of_the_web(path, res)
        if self.options().get("defender", True):
            self._defender(path, res)
        if online:
            self._online(sha, res)
        return res.finalize()

    def scan_bytes(self, data: bytes, name: str) -> ScanResult:
        """Analyse in-memory content (attachments, archive members, tests)."""
        res = ScanResult(target=name)
        sha = hashlib.sha256(data).hexdigest()
        res.extra.update({"name": name, "size": len(data), "sha256": sha})
        self.analyse_bytes(data, name, res, sha=sha)
        return res.finalize()

    # ------------------------------------------------------------ content
    def analyse_bytes(self, data: bytes, name: str, res: ScanResult, sha: str | None = None,
                      truncated: bool = False, depth: int = 0) -> None:
        kind = detect_type(data[:40000], name)
        ext_lower = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if kind == "text" and ext_lower in ("html", "htm", "shtml", "xhtml", "svg"):
            kind = "svg" if ext_lower == "svg" else "html"  # web content saved as text
        res.extra.setdefault("type", kind)
        self._name_checks(name, kind, res)

        sha = sha or hashlib.sha256(data).hexdigest()
        if sha in KNOWN_BAD_SHA256:
            res.add("critical", _("Signature malveillante connue : {name}",
                                  name=KNOWN_BAD_SHA256[sha]),
                    _("L'empreinte SHA-256 du fichier correspond à une menace répertoriée."),
                    "signature")
        elif _EICAR in data[:4096]:
            res.add("critical", _("Fichier de test antivirus EICAR"),
                    _("Ce fichier contient la signature de test EICAR, détectée par tous les"
                      " antivirus."), "signature")
        res.source(_("Signatures locales"), "ok")

        if kind == "pdf":
            analyse_pdf(data, res, self._offline_url_check)
            res.source(_("Analyse PDF"), "ok", _("mots-clés, JavaScript, actions, liens"))
        elif kind == "zip":
            self._zip(data, name, res, depth)
        elif kind == "ole":
            self._ole(data, res)
        elif kind == "exe":
            self._pe(data, res)
        elif kind == "lnk":
            self._lnk(data, res)
        elif kind in ("html", "svg"):
            self._html(data, res)
        elif kind == "rtf":
            self._rtf(data, res)
        elif kind == "iso":
            res.add("medium", _("Image disque (ISO)"),
                    _("Les fichiers ISO servent souvent à contourner les protections de Windows"
                      " pour livrer un programme malveillant."), "type")
        elif kind in ("rar", "7z", "gzip"):
            res.add("info", _("Archive compressée"),
                    _("Ce format d'archive n'est pas décompressé par CyberWitch ; l'analyse"
                      " antivirus du système reste active."), "type")

        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if kind == "text" or ext in ("js", "jse", "vbs", "vbe", "ps1", "psm1", "bat", "cmd",
                                     "hta", "wsf", "sct", "py", "sh"):
            self._script(data, ext, res)
        if truncated:
            res.add("info", _("Analyse partielle"),
                    _("Seuls les {n} premiers Mo ont été analysés en profondeur.",
                      n=MAX_CONTENT_BYTES // (1024 * 1024)))

    def _name_checks(self, name: str, kind: str, res: ScanResult) -> None:
        if RTLO in name:
            res.add("critical", _("Nom de fichier truqué (caractère d'inversion)"),
                    _("Le nom contient un caractère invisible qui inverse l'affichage de"
                      " l'extension pour faire passer un programme pour un document."), "name")
        parts = name.lower().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if len(parts) >= 3 and ext in DANGEROUS_EXTENSIONS and parts[-2] in DOCUMENT_EXTENSIONS:
            res.add("critical", _("Double extension trompeuse"),
                    _("« {name} » se fait passer pour un fichier .{fake} mais c'est en"
                      " réalité un fichier .{ext} exécutable.", name=name, fake=parts[-2],
                      ext=ext), "name")
        if re.search(r"\s{5,}\.[a-z0-9]{2,5}$", name.lower()):
            res.add("high", _("Extension cachée par des espaces"),
                    _("De nombreux espaces repoussent la vraie extension hors de la vue."), "name")
        if kind == "exe" and ext not in ("exe", "dll", "scr", "sys", "com", "cpl", "msi", "ocx",
                                         "efi", "mui", "drv", "tmp", "bin", ""):
            res.add("critical", _("Programme déguisé"),
                    _("Ce fichier .{ext} est en réalité un programme Windows (exécutable).",
                      ext=ext or "?"), "name")
        elif kind == "zip" and ext in ("pdf", "jpg", "png", "txt", "mp3", "mp4"):
            res.add("medium", _("Type de fichier incohérent"),
                    _("Le fichier .{ext} est en réalité une archive.", ext=ext), "name")
        elif kind == "html" and ext in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png"):
            res.add("high", _("Page web déguisée en document"),
                    _("Le fichier .{ext} est en réalité une page HTML.", ext=ext), "name")
        elif ext in ("js", "jse", "vbs", "vbe", "wsf", "hta", "scr", "pif", "lnk", "cpl",
                     "sct", "wsc", "chm", "xll", "one", "appinstaller"):
            res.add("medium", _("Type de fichier à haut risque (.{ext})", ext=ext),
                    _("Ce type de fichier exécute du code dès qu'on l'ouvre et est rarement"
                      " échangé légitimement."), "type")

    def _offline_url_check(self, url: str) -> ScanResult:
        if self.url_checker:
            return self.url_checker(url)
        return ScanResult(target=url).finalize()

    # --------------------------------------------------------------- formats
    def _zip(self, data: bytes, name: str, res: ScanResult, depth: int) -> None:
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            infos = zf.infolist()
        except (zipfile.BadZipFile, ValueError, OSError):
            res.add("low", _("Archive endommagée"),
                    _("L'archive ne peut pas être lue correctement (structure invalide)."), "type")
            return
        names = [i.filename for i in infos]
        if "[Content_Types].xml" in names:
            self._ooxml(zf, names, res)
            res.source(_("Analyse Office"), "ok", _("macros, modèles distants, DDE"))
            return
        if any(n.startswith("META-INF/") for n in names) and \
                any(n.endswith(".class") for n in names):
            res.add("medium", _("Programme Java (JAR)"),
                    _("L'archive contient du code Java exécutable."), "type")

        res.source(_("Analyse d'archive"), "ok", _("{n} élément(s)", n=len(infos)))
        encrypted = [i for i in infos if i.flag_bits & 0x1]
        if encrypted:
            res.add("medium", _("Archive protégée par mot de passe"),
                    _("Le contenu chiffré ne peut pas être analysé : technique fréquente pour"
                      " échapper aux antivirus."), "archive")
        total_unc = sum(i.file_size for i in infos)
        if total_unc > 1024 ** 3 and total_unc > 100 * max(1, len(data)):
            res.add("high", _("Bombe de décompression possible"),
                    _("Le contenu décompressé est démesuré par rapport à la taille de"
                      " l'archive."), "archive")
        risky = []
        budget = 120 * 1024 * 1024
        for info in infos[:500]:
            member = info.filename.rsplit("/", 1)[-1]
            if not member:
                continue
            parts = member.lower().split(".")
            ext = parts[-1] if len(parts) > 1 else ""
            if ext in DANGEROUS_EXTENSIONS:
                risky.append(member)
                if len(parts) >= 3 and parts[-2] in DOCUMENT_EXTENSIONS:
                    res.add("critical", _("Programme déguisé dans l'archive"),
                            _("« {name} » utilise une double extension trompeuse.", name=member),
                            "archive")
            if (depth == 0 and not info.flag_bits & 0x1 and info.file_size <= MAX_ARCHIVE_MEMBER
                    and budget > 0):
                try:
                    inner = zf.read(info)
                except Exception:
                    continue
                budget -= len(inner)
                sub = ScanResult(target=member)
                self.analyse_bytes(inner, member, sub, depth=depth + 1)
                for f in sub.findings:
                    if f.severity in ("medium", "high", "critical"):
                        res.add(f.severity, _("{title} (dans {name})", title=f.title, name=member),
                                f.detail, f.category)
        if risky:
            res.add("high", _("Archive contenant des fichiers exécutables"),
                    _("Éléments à risque : {list}.", list=", ".join(risky[:6])), "archive")

    def _ooxml(self, zf: zipfile.ZipFile, names: list[str], res: ScanResult) -> None:
        vba = [n for n in names if n.lower().endswith("vbaproject.bin")]
        if vba:
            blob = zf.read(vba[0])
            self._vba(blob, res)
        for n in names:
            if not n.endswith(".rels"):
                continue
            try:
                xml = zf.read(n).decode("utf-8", "ignore")
            except Exception:
                continue
            for m in re.finditer(r'<Relationship [^>]*?Type="([^"]+)"[^>]*?Target="([^"]+)"'
                                 r'[^>]*?TargetMode="External"', xml):
                rtype, target = m.group(1), m.group(2)
                if "attachedTemplate" in rtype or "oleObject" in rtype or "frame" in rtype:
                    res.add("high", _("Chargement d'un modèle ou objet distant"),
                            _("À l'ouverture, le document télécharge du contenu depuis"
                              " « {target} » (technique d'injection de modèle).", target=target),
                            "office")
        for n in names:
            if re.match(r"(word/document|xl/worksheets/.*|word/.*)\.xml$", n):
                try:
                    xml = zf.read(n).decode("utf-8", "ignore")
                except Exception:
                    continue
                if re.search(r"DDEAUTO|\bDDE\b", xml):
                    res.add("high", _("Champ DDE (exécution de commande)"),
                            _("Le document contient un champ DDE qui peut lancer une commande."),
                            "office")
                    break
        if any(n.lower().startswith("xl/macrosheets/") for n in names):
            res.add("high", _("Macros Excel 4.0 (XLM)"),
                    _("Feuilles de macros anciennes, très utilisées par les logiciels"
                      " malveillants."), "office")

    def _ole(self, data: bytes, res: ScanResult) -> None:
        if b"_VBA_PROJECT" in data or b"VBA" in data and b"Attribut" in data:
            self._vba(data, res)
        if re.search(rb"Equation\.3|EQNEDT32", data, re.I):
            res.add("high", _("Objet Équation (CVE-2017-11882)"),
                    _("Objet utilisé par une faille très exploitée de Microsoft Office."),
                    "office")
        res.source(_("Analyse Office"), "ok", _("document OLE"))

    def _vba(self, blob: bytes, res: ScanResult) -> None:
        code = extract_vba_text(blob)
        auto = sorted({k for k in VBA_AUTOEXEC if re.search(rf"\b{k}\b", code, re.I)})
        susp = sorted({k.strip() for k in VBA_SUSPICIOUS if k.lower() in code.lower()})
        res.extra["macros"] = {"autoexec": auto, "suspicious": susp}
        if auto and susp:
            res.add("critical", _("Macro malveillante probable"),
                    _("Une macro se lance automatiquement ({auto}) et utilise des fonctions"
                      " dangereuses ({funcs}).", auto=", ".join(auto), funcs=", ".join(susp[:6])),
                    "office")
        elif auto:
            res.add("high", _("Macro exécutée automatiquement"),
                    _("Le document lance une macro à l'ouverture ({auto}).", auto=", ".join(auto)),
                    "office")
        elif susp:
            res.add("medium", _("Macro utilisant des fonctions sensibles"),
                    _("Fonctions : {list}.", list=", ".join(susp[:6])), "office")
        else:
            res.add("medium", _("Le document contient des macros"),
                    _("N'activez pas les macros si vous n'attendiez pas ce document."), "office")

    def _pe(self, data: bytes, res: ScanResult) -> None:
        res.add("info", _("Programme Windows (exécutable)"),
                _("Un programme peut modifier votre ordinateur : ne l'ouvrez que s'il provient"
                  " d'un éditeur de confiance."), "type")
        e = entropy(data[: 4 * 1024 * 1024])
        if e > 7.4:
            res.add("low", _("Programme compressé ou chiffré"),
                    _("Entropie élevée ({value}/8) : le code est peut-être compacté pour masquer"
                      " son contenu.", value=f"{e:.2f}"), "exe")
        text = data[: 8 * 1024 * 1024]
        hits = [_(label) for pattern, label in SCRIPT_PATTERNS[:7]
                if pattern.search(text.decode("latin-1", "ignore"))]
        if len(hits) >= 2:
            res.add("medium", _("Comportements suspects dans le programme"),
                    _("Chaînes trouvées : {list}.", list="; ".join(hits[:4])), "exe")
        res.source(_("Analyse d'exécutable"), "ok")

    def _lnk(self, data: bytes, res: ScanResult) -> None:
        text = data.decode("utf-16-le", "ignore") + data.decode("latin-1", "ignore")
        if re.search(r"powershell|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil",
                     text, re.I):
            res.add("critical", _("Raccourci lançant une commande cachée"),
                    _("Ce raccourci exécute un interpréteur de commandes : technique classique"
                      " de logiciel malveillant."), "lnk")
        else:
            res.add("medium", _("Raccourci Windows téléchargé"),
                    _("Un fichier .lnk reçu d'Internet est inhabituel."), "lnk")

    def _html(self, data: bytes, res: ScanResult) -> None:
        text = data[: 4 * 1024 * 1024].decode("utf-8", "ignore")
        low = text.lower()
        if re.search(r"<input[^>]+type=[\"']?password", low):
            action = re.search(r"<form[^>]+action=[\"']?(https?://[^\"' >]+)", low)
            detail = _("Une page enregistrée qui demande un mot de passe est typique des pièces"
                       " jointes de phishing.")
            if action:
                detail += " " + _("Les données sont envoyées vers {url}.", url=action.group(1))
            res.add("high", _("Formulaire de mot de passe dans un fichier local"), detail, "html")
        if re.search(r"atob\s*\(", low) and re.search(
                r"msSaveOrOpenBlob|\.download\s*=|createObjectURL", text):
            res.add("high", _("Contrebande HTML (HTML smuggling)"),
                    _("La page reconstruit et télécharge un fichier caché dans son code."), "html")
        if re.search(r"window\.location(\.href)?\s*=\s*[\"']https?://", low) and len(text) < 4000:
            res.add("low", _("Redirection automatique"),
                    _("La page renvoie immédiatement vers un site externe."), "html")
        if re.search(r"<script", low) and "svg" in res.extra.get("type", ""):
            res.add("medium", _("Image SVG contenant du script"),
                    _("Une image ne devrait pas exécuter de code."), "html")

    def _rtf(self, data: bytes, res: ScanResult) -> None:
        if re.search(rb"\\objupdate|\\objdata|\\objautlink", data):
            res.add("medium", _("Objet intégré à exécution automatique (RTF)"),
                    _("Le document contient un objet OLE mis à jour automatiquement."), "office")
        if re.search(rb"Equation\.3|EQNEDT32|0002CE02-0000-0000-C000-000000000046", data, re.I):
            res.add("high", _("Objet Équation (CVE-2017-11882)"),
                    _("Objet utilisé par une faille très exploitée de Microsoft Office."),
                    "office")

    def _script(self, data: bytes, ext: str, res: ScanResult) -> None:
        text = data[: 2 * 1024 * 1024].decode("utf-8", "ignore")
        if "\x00" in text[:200]:
            text = data[: 2 * 1024 * 1024].decode("utf-16-le", "ignore")
        hits = [_(label) for pattern, label in SCRIPT_PATTERNS if pattern.search(text)]
        if not hits:
            return
        executable = ext in ("js", "jse", "vbs", "vbe", "ps1", "psm1", "bat", "cmd", "hta",
                             "wsf", "sct")
        sev = "high" if (executable and len(hits) >= 2) else "medium" if executable else "low"
        if len(hits) >= 3 and executable:
            sev = "critical"
        res.add(sev, _("Commandes dangereuses dans le script"),
                _("Comportements : {list}.", list="; ".join(hits[:5])), "script")

    # ---------------------------------------------------------------- origin
    def _mark_of_the_web(self, path: Path, res: ScanResult) -> None:
        if sys.platform != "win32":
            return
        try:
            with open(f"{path}:Zone.Identifier", "r", encoding="utf-8", errors="ignore") as fh:
                zone = fh.read()
        except OSError:
            return
        zone_id = re.search(r"ZoneId=(\d)", zone)
        host_url = re.search(r"HostUrl=(\S+)", zone)
        referrer = re.search(r"ReferrerUrl=(\S+)", zone)
        if zone_id and zone_id.group(1) in ("3", "4"):
            res.extra["origin_url"] = host_url.group(1) if host_url else None
            res.extra["referrer_url"] = referrer.group(1) if referrer else None
            detail = _("téléchargé depuis Internet")
            if host_url:
                detail += f" ({host_url.group(1)[:80]})"
            res.source(_("Origine du fichier"), "ok", detail)
            checks = (
                (host_url, N_("Source du téléchargement dangereuse"),
                 N_("Source du téléchargement suspecte")),
                (referrer, N_("Page d'origine dangereuse"), N_("Page d'origine suspecte")),
            )
            for m, title_danger, title_susp in checks:
                if not m or not self.url_checker:
                    continue
                url = m.group(1)
                if not url.lower().startswith(("http://", "https://")):
                    continue
                r = self.url_checker(url)
                detail = _("Le fichier provient de {url} : {reasons}.", url=url[:120],
                           reasons=", ".join(r.top_reasons(2)))
                if r.verdict == "dangerous":
                    res.add("high", _(title_danger), detail, "origin")
                elif r.verdict == "suspicious":
                    res.add("medium", _(title_susp), detail, "origin")

    # ---------------------------------------------------------------- engines
    def _defender(self, path: Path, res: ScanResult) -> None:
        exe = find_defender()
        if not exe:
            res.source("Microsoft Defender", "skipped", _("non disponible sur ce système"))
            return
        try:
            proc = subprocess.run(
                [exe, "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"],
                capture_output=True, text=True, timeout=180,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (subprocess.TimeoutExpired, OSError) as exc:
            res.source("Microsoft Defender", "error", str(exc)[:120])
            return
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode == 2:
            names = re.findall(r"Threat\s*:\s*(.+)", out)
            label = names[0].strip() if names else _("menace")
            res.add("critical", _("Microsoft Defender : {name}", name=label),
                    _("Le moteur antivirus de Windows a identifié ce fichier comme"
                      " malveillant."), "antivirus")
            res.source("Microsoft Defender", "hit", label)
        elif proc.returncode == 0:
            res.source("Microsoft Defender", "ok", _("aucune menace trouvée"))
        else:
            if not path.exists():
                res.add("high", _("Fichier supprimé par l'antivirus"),
                        _("Le fichier a disparu pendant l'analyse : il a probablement été mis en"
                          " quarantaine par Windows."), "antivirus")
                res.source("Microsoft Defender", "hit", _("fichier retiré"))
            else:
                res.source("Microsoft Defender", "error", f"code {proc.returncode}")

    def _online(self, sha: str, res: ScanResult) -> None:
        keys = self.keys() or {}
        vt = keys.get("vt")
        vt_name = _("VirusTotal (empreinte)")
        if vt:
            try:
                out = ti.virustotal_file(sha, vt)
                if not out["known"]:
                    res.source(vt_name, "ok", _("fichier inconnu de VirusTotal"))
                else:
                    mal = out["malicious"]
                    if mal >= 3:
                        res.add("critical", _("{n} antivirus détectent ce fichier (VirusTotal)",
                                              n=mal),
                                out.get("label") or _("Détection multi-moteurs."), "antivirus")
                        res.source(vt_name, "hit", _("{n} détections", n=mal))
                    elif mal >= 1 or out["suspicious"] >= 2:
                        res.add("medium", _("Détection isolée sur VirusTotal"),
                                _("{mal} moteur(s) malveillant, {sus} suspect(s).",
                                  mal=mal, sus=out["suspicious"]), "antivirus")
                        res.source(vt_name, "hit", _("{n} détections", n=mal))
                    else:
                        res.source(vt_name, "ok", _("aucune détection"))
            except ti.IntelError as exc:
                res.source(vt_name, "error", str(exc))
        else:
            res.source(vt_name, "skipped", _("clé API non configurée"))
        abuse = keys.get("abusech")
        if abuse:
            try:
                out = ti.malwarebazaar_lookup(sha, abuse)
                if out["match"]:
                    res.add("critical", _("Logiciel malveillant répertorié (MalwareBazaar)"),
                            _("Famille : {name}.", name=out.get("signature") or _("inconnue")),
                            "antivirus")
                    res.source("MalwareBazaar", "hit", out.get("signature", ""))
                else:
                    res.source("MalwareBazaar", "ok", _("empreinte inconnue"))
            except ti.IntelError as exc:
                res.source("MalwareBazaar", "error", str(exc))


_DEFENDER_CACHE: list[str | None] = []


def find_defender() -> str | None:
    """Locate MpCmdRun.exe (Microsoft Defender command-line scanner)."""
    if _DEFENDER_CACHE:
        return _DEFENDER_CACHE[0]
    found = None
    if sys.platform == "win32":
        candidates = []
        platform_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / \
            "Microsoft" / "Windows Defender" / "Platform"
        if platform_dir.exists():
            for d in sorted(platform_dir.iterdir(), reverse=True):
                candidates.append(d / "MpCmdRun.exe")
        candidates.append(Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
                          / "Windows Defender" / "MpCmdRun.exe")
        for c in candidates:
            if c.exists():
                found = str(c)
                break
    _DEFENDER_CACHE.append(found)
    return found
