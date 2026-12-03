"""CyberWitch core: wires engines, database, background services and notifications.

The core is UI-agnostic except for Qt signals, which are thread-safe: engines
and services run in worker threads and the interface reacts to the signals.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QObject, Signal, Slot

from . import config, i18n, secret_store
from .i18n import _
from .database import Database
from .engines import breach
from .engines.common import CLEAN, DANGEROUS, SUSPICIOUS, ScanResult
from .engines.file_scanner import FileScanner, find_defender
from .engines.phishing import PhishingAnalyzer
from .engines.threat_intel import FeedStore, IntelError, virustotal_upload
from .engines.url_scanner import UrlScanner
from .services import autostart
from .services.download_watcher import DownloadWatcher
from .services.local_api import LocalApiServer
from .services.quarantine import Quarantine, QuarantineError

log = logging.getLogger(__name__)

DEFAULTS: dict[str, Any] = {
    "onboarded": False,
    "user_name": "",
    "watch_enabled": True,
    "watch_folders": [],
    "auto_quarantine": False,
    "use_defender": True,
    "popups": True,
    "popup_warnings": True,
    "popup_seconds": 10,
    "sound": True,
    "feed_auto": True,
    "leak_monitor": True,
    "warn_suspicious_sites": True,
    "paused_until": 0,
    "extension_last_seen": 0,
    "extension_checked": 0,
    "language": i18n.DEFAULT_LANGUAGE,
}

API_KEYS = {
    "gsb": "Google Safe Browsing",
    "vt": "VirusTotal",
    "abusech": "abuse.ch (URLhaus / MalwareBazaar)",
    "hibp": "Have I Been Pwned",
}

LEAK_INTERVAL = 24 * 3600
NOTIFY_SAME_HOST_EVERY = 10 * 60

# --- Notification texts (Halloween titles from the CyberWitch brief) --------
T_SITE = "A haunted website detected!"
T_FILE_WARN = "A monster is hiding!"
T_FILE_DANGER = "A cursed file has been detected!"
T_PDF_DANGER = "A cursed document has been detected!"
T_PHISHING = "The witch is trying to steal your identity!"
T_DEFEATED = "The threat has been defeated!"
T_LEAK = "Your secrets escaped the crypt!"
T_INFO = "The witch is watching over you"
T_SITE_WARN = "A suspicious path in the woods!"
T_IGNORED = "You ignored the witch's warning"


class Core(QObject):
    notification_created = Signal(dict)
    stats_changed = Signal()
    history_changed = Signal(str)            # url | file | phishing | leak | quarantine
    protection_changed = Signal()
    language_changed = Signal(str)
    feed_updated = Signal(str)               # status message
    folder_scan_progress = Signal(int, int)  # done, total
    task_done = Signal(object, object, object)  # callback, result, error  (main thread)

    def __init__(self, db_path: Path | str | None = None, start_services: bool = True):
        super().__init__()
        config.ensure_dirs()
        self.db = Database(db_path or config.DB_PATH)
        self._ensure_defaults()
        i18n.set_language(self.db.get_setting("language", i18n.DEFAULT_LANGUAGE))
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="cw-task")
        self.feed = FeedStore(self.db)
        self.url_scanner = UrlScanner(feed=self.feed, keys=self.api_keys)
        self.file_scanner = FileScanner(
            url_checker=lambda u: self.url_scanner.scan(u, online=False),
            keys=self.api_keys,
            options=lambda: {"defender": self.setting("use_defender")})
        self.phishing = PhishingAnalyzer(
            url_checker=lambda u: self.url_scanner.scan(u, online=False),
            file_checker=self.file_scanner.scan_bytes)
        self.catalog = breach.BreachCatalog(config.CACHE_DIR / "hibp_breaches.json")
        self.quarantine = Quarantine(self.db, config.QUARANTINE_DIR)
        self.watcher = DownloadWatcher(self._on_download)
        self.api = LocalApiServer(self, config.API_HOST, config.API_PORT)
        self._notified_hosts: dict[str, float] = {}
        self._folder_scan_cancel = threading.Event()
        self.closed = False
        self.task_done.connect(self._dispatch_task)
        if start_services:
            self.start_services()

    # ================================================================ setup
    def _ensure_defaults(self) -> None:
        for key, value in DEFAULTS.items():
            if self.db.get_setting(key) is None:
                self.db.set_setting(key, value)
        if not self.db.get_setting("watch_folders"):
            self.db.set_setting("watch_folders", [str(config.default_downloads_dir())])

    def start_services(self) -> None:
        self.api.start()
        self.apply_watcher()
        if self.setting("feed_auto"):
            self.update_feed_if_needed()

    def shutdown(self) -> None:
        if self.closed:
            return
        self.closed = True
        self._folder_scan_cancel.set()
        self.watcher.stop()
        self.api.stop()
        self.pool.shutdown(wait=False, cancel_futures=True)
        self.db.close()

    # ============================================================== settings
    def setting(self, key: str) -> Any:
        return self.db.get_setting(key, DEFAULTS.get(key))

    def set_setting(self, key: str, value: Any) -> None:
        self.db.set_setting(key, value)
        if key == "language":
            i18n.set_language(value)
            self.url_scanner.clear_cache()
            self.language_changed.emit(i18n.language())
        if key in ("watch_enabled", "watch_folders"):
            self.apply_watcher()
        if key in ("paused_until", "watch_enabled"):
            self.protection_changed.emit()

    def api_keys(self) -> dict:
        return {k: secret_store.unprotect(self.db.get_setting(f"key_{k}", "")) for k in API_KEYS}

    def set_api_key(self, name: str, value: str) -> None:
        self.db.set_setting(f"key_{name}", secret_store.protect(value.strip()))
        self.url_scanner.clear_cache()

    # ============================================================ protection
    @property
    def paused(self) -> bool:
        return time.time() < (self.setting("paused_until") or 0)

    def pause(self, seconds: int) -> None:
        self.set_setting("paused_until", time.time() + seconds)

    def resume(self) -> None:
        self.set_setting("paused_until", 0)

    def apply_watcher(self) -> None:
        if self.setting("watch_enabled"):
            self.watcher.start(self.setting("watch_folders") or [])
        else:
            self.watcher.stop()
        self.protection_changed.emit()

    def extension_connected(self) -> bool:
        return time.time() - (self.setting("extension_last_seen") or 0) < 15 * 60

    def protection_state(self) -> dict:
        """Overall status shown on the dashboard and in the tray."""
        stats = self.db.stats()
        modules = {
            "watcher": self.watcher.running,
            "api": self.api.running,
            "extension": self.extension_connected(),
            "feed": self.feed.size > 0,
            "defender": bool(find_defender()) and bool(self.setting("use_defender")),
        }
        if self.paused:
            level, title, text = "paused", _("Protection en pause"), \
                _("La surveillance reprendra automatiquement.")
        elif stats["unresolved_dangers"]:
            level, title, text = "danger", _("Menaces à traiter"), \
                _("{n} fichier(s) dangereux en attente de décision.",
                  n=stats["unresolved_dangers"])
        elif not modules["watcher"] or not modules["api"]:
            level, title, text = "partial", _("Protection partielle"), \
                _("Certains modules de protection sont désactivés.")
        else:
            level, title, text = "active", _("Protection active"), _("Tout est en sécurité !")
        return {"level": level, "title": title, "text": text, "modules": modules,
                "stats": stats}

    # ========================================================= notifications
    def notify(self, level: str, title: str, message: str, category: str = "general",
               ref_table: str | None = None, ref_id: int | None = None,
               popup: bool = True) -> dict:
        nid = self.db.add_notification(level, title, message, category, ref_table, ref_id)
        payload = {"id": nid, "level": level, "title": title, "message": message,
                   "category": category, "ref_table": ref_table, "ref_id": ref_id,
                   "popup": popup, "created_at": time.time()}
        self.notification_created.emit(payload)
        return payload

    # ================================================================== URLs
    def check_url(self, url: str, origin: str = "manual", online: bool = True,
                  record: bool = True) -> ScanResult:
        res = self.url_scanner.scan(url, online=online)
        host = res.extra.get("host", "")
        store = record and (origin == "manual" or res.verdict in (DANGEROUS, SUSPICIOUS))
        if store:
            rid = self.db.add_url_check(res.target, host, res.verdict, res.score,
                                        res.findings_dicts(), res.sources_dicts(), origin)
            res.extra["id"] = rid
            self.history_changed.emit("url")
            self.stats_changed.emit()
        if res.verdict == DANGEROUS and origin != "manual":
            if self._should_notify_host(host):
                self.notify("danger", _(T_SITE),
                            _("Ce site présente des signes de phishing. Évite de communiquer tes"
                              " informations personnelles. ({host})", host=host), "website",
                            "url_checks", res.extra.get("id"))
        elif res.verdict == SUSPICIOUS and origin != "manual":
            if self._should_notify_host(host):
                self.notify("warning", _(T_SITE_WARN),
                            _("Le site {host} présente des signes suspects. Reste prudent.",
                              host=host),
                            "website", "url_checks", res.extra.get("id"),
                            popup=bool(self.setting("popup_warnings")))
        return res

    def _should_notify_host(self, host: str) -> bool:
        now = time.time()
        last = self._notified_hosts.get(host, 0)
        if now - last < NOTIFY_SAME_HOST_EVERY:
            return False
        self._notified_hosts[host] = now
        return True

    # ----- browser-extension API (called from the HTTP server thread) -------
    def api_status(self) -> dict:
        self.db.set_setting("extension_last_seen", time.time())
        return {"app": config.APP_NAME, "version": config.VERSION,
                "paused": self.paused, "user": self.setting("user_name") or "",
                "lang": i18n.language(),
                "warn_suspicious": bool(self.setting("warn_suspicious_sites"))}

    def api_check_url(self, url: str) -> dict:
        was_connected = self.extension_connected()
        self.db.set_setting("extension_last_seen", time.time())
        if not was_connected:
            self.protection_changed.emit()
        if self.paused:
            return {"verdict": "paused", "url": url}
        res = self.check_url(url, origin="extension")
        if res.verdict == CLEAN:
            self.db.set_setting("extension_checked", (self.setting("extension_checked") or 0) + 1)
        return {
            "verdict": res.verdict, "label": res.label, "score": res.score, "url": res.target,
            "host": res.extra.get("host", ""),
            "reasons": [{"severity": f.severity, "title": f.title, "detail": f.detail}
                        for f in res.findings if f.severity != "info"][:6],
            "warn_suspicious": bool(self.setting("warn_suspicious_sites")),
            "lang": i18n.language(),
        }

    def api_proceed(self, url: str) -> dict:
        self.notify("info", _(T_IGNORED),
                    _("Tu as choisi de continuer vers {url}. Reste très prudent.", url=url[:100]),
                    "website", popup=False)
        return {"ok": True}

    # ================================================================= files
    def scan_file(self, path: str | Path, origin: str = "manual",
                  online: bool = True) -> tuple[ScanResult, int]:
        path = Path(path)
        res = self.file_scanner.scan(path, online=online)
        scan_id = self.db.add_file_scan(
            str(path), path.name, res.extra.get("size"), res.extra.get("sha256"),
            res.extra.get("type", ""), res.verdict, res.score, res.findings_dicts(),
            res.sources_dicts(), origin)
        res.extra["id"] = scan_id
        self.history_changed.emit("file")
        self.stats_changed.emit()
        if origin != "manual" or res.verdict in (DANGEROUS, SUSPICIOUS):
            self._file_alert(res, scan_id, origin)
        return res, scan_id

    def _file_alert(self, res: ScanResult, scan_id: int, origin: str) -> None:
        name = res.extra.get("name") or _("fichier")
        is_pdf = res.extra.get("type") == "pdf"
        # a folder scan reports one summary pop-up at the end instead of one per file
        popup = origin != "folder_scan"
        reasons = ", ".join(res.top_reasons(2))
        if res.verdict == DANGEROUS:
            if origin == "watcher" and self.setting("auto_quarantine") \
                    and Path(res.target).exists():
                try:
                    self.quarantine.isolate(res.target, scan_id, res.extra.get("sha256"),
                                            reasons)
                    self.history_changed.emit("quarantine")
                    self.stats_changed.emit()
                    self.notify("protected", _(T_DEFEATED),
                                _("« {name} » était dangereux et a été placé en quarantaine"
                                  " automatiquement. ({reasons})", name=name, reasons=reasons),
                                "malware", "file_scans", scan_id)
                    return
                except QuarantineError as exc:
                    log.warning("auto-quarantine failed: %s", exc)
            title = _(T_PDF_DANGER) if is_pdf else _(T_FILE_DANGER)
            msg = (_("« {name} » : Do not open it before verification. ({reasons})",
                     name=name, reasons=reasons) if is_pdf
                   else _("« {name} » contient un code malveillant. ({reasons})",
                          name=name, reasons=reasons))
            self.notify("danger", title, msg, "malware", "file_scans", scan_id, popup=popup)
        elif res.verdict == SUSPICIOUS:
            self.notify("warning", _(T_FILE_WARN),
                        _("« {name} » présente des caractéristiques suspectes. Une vérification"
                          " supplémentaire est nécessaire. ({reasons})", name=name,
                          reasons=reasons), "malware", "file_scans",
                        scan_id, popup=popup and bool(self.setting("popup_warnings")))

    def _on_download(self, path: Path) -> None:
        """Called by the downloads guardian (worker thread)."""
        if self.paused:
            return
        if not path.exists():
            self.notify("warning", _(T_FILE_WARN),
                        _("« {name} » a disparu juste après son téléchargement : il a"
                          " probablement été bloqué par l'antivirus de Windows.",
                          name=path.name), "malware",
                        popup=bool(self.setting("popup_warnings")))
            return
        self.scan_file(path, origin="watcher")

    def quarantine_scan(self, scan_id: int) -> int:
        scan = self.db.get_file_scan(scan_id)
        if not scan:
            raise QuarantineError(_("Analyse introuvable."))
        reasons = ", ".join(f["title"] for f in scan["findings"]
                            if f["severity"] != "info")[:200]
        item = self.quarantine.isolate(scan["path"], scan_id, scan.get("sha256"), reasons)
        self.history_changed.emit("quarantine")
        self.history_changed.emit("file")
        self.stats_changed.emit()
        self.notify("protected", _(T_DEFEATED),
                    _("« {name} » a été placé en quarantaine. Il ne peut plus nuire.",
                      name=scan["name"]),
                    "malware", "file_scans", scan_id)
        return item

    def delete_scanned_file(self, scan_id: int) -> None:
        scan = self.db.get_file_scan(scan_id)
        if not scan:
            raise QuarantineError(_("Analyse introuvable."))
        try:
            Quarantine.delete_file(scan["path"])
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise QuarantineError(_("Suppression impossible : {error}", error=exc)) from exc
        self.db.set_file_action(scan_id, "deleted")
        self.history_changed.emit("file")
        self.stats_changed.emit()
        self.notify("protected", _(T_DEFEATED), _("« {name} » a été supprimé.", name=scan["name"]),
                    "malware",
                    "file_scans", scan_id)

    def ignore_scan(self, scan_id: int) -> None:
        self.db.set_file_action(scan_id, "ignored")
        self.history_changed.emit("file")
        self.stats_changed.emit()
        self.protection_changed.emit()

    def restore_quarantine(self, item_id: int) -> Path:
        target = self.quarantine.restore(item_id)
        self.history_changed.emit("quarantine")
        self.stats_changed.emit()
        return target

    def delete_quarantine(self, item_id: int) -> None:
        self.quarantine.delete(item_id)
        self.history_changed.emit("quarantine")
        self.stats_changed.emit()

    def upload_to_virustotal(self, path: str) -> dict:
        key = self.api_keys().get("vt")
        if not key:
            raise IntelError(_("Clé VirusTotal non configurée."))
        return virustotal_upload(path, key)

    def scan_folder(self, folder: str | Path, recursive: bool = False) -> dict:
        """Full scan of a folder (worker thread). Emits folder_scan_progress."""
        self._folder_scan_cancel.clear()
        folder = Path(folder)
        files = [p for p in (folder.rglob("*") if recursive else folder.iterdir())
                 if p.is_file()] if folder.is_dir() else []
        total = len(files)
        summary = {"total": total, "dangerous": 0, "suspicious": 0, "clean": 0}
        self.folder_scan_progress.emit(0, total)
        for i, p in enumerate(files, 1):
            if self._folder_scan_cancel.is_set():
                summary["cancelled"] = True
                break
            try:
                res, _scan_id = self.scan_file(p, origin="folder_scan", online=False)
                summary[res.verdict if res.verdict in summary else "clean"] += 1
            except Exception:
                log.exception("scan failed for %s", p)
            self.folder_scan_progress.emit(i, total)
        level = "danger" if summary["dangerous"] else "warning" if summary["suspicious"] \
            else "protected"
        self.notify(level, _(T_DEFEATED) if level == "protected" else _(T_FILE_WARN),
                    _("Analyse de « {folder} » terminée : {total} fichier(s), {dangerous}"
                      " dangereux, {suspicious} suspect(s).", folder=folder.name,
                      total=summary["total"], dangerous=summary["dangerous"],
                      suspicious=summary["suspicious"]),
                    "malware", popup=level != "protected")
        return summary

    def cancel_folder_scan(self) -> None:
        self._folder_scan_cancel.set()

    # ============================================================== phishing
    def analyse_message(self, raw: str | bytes) -> ScanResult:
        res = self.phishing.analyse(raw)
        subject = res.extra.get("subject", "")[:200]
        sender = res.extra.get("sender", "")[:200]
        pid = self.db.add_phishing_check(subject, sender, res.verdict, res.score,
                                         res.findings_dicts())
        res.extra["id"] = pid
        self.history_changed.emit("phishing")
        self.stats_changed.emit()
        if res.verdict == DANGEROUS:
            self.notify("danger", _(T_PHISHING),
                        _("Lien suspect détecté dans ce message. Ne communique aucune"
                          " information."),
                        "phishing", "phishing_checks", pid, popup=False)
        return res

    # ================================================================= leaks
    def check_email_leaks(self, address: str) -> tuple[list[dict], str]:
        found, source = breach.check_email(address, self.api_keys().get("hibp") or None)
        self.db.add_leak_check("email", address.strip().lower(), found)
        self.history_changed.emit("leak")
        if found:
            self.notify("warning", _(T_LEAK),
                        _("Votre adresse e-mail apparaît dans {n} fuite(s) de données"
                          " connue(s). Consultez les recommandations.", n=len(found)),
                        "leak", popup=False)
        return found, source

    def check_service_leaks(self, service: str) -> list[dict]:
        found = self.catalog.for_service(service)
        self.db.add_leak_check("service", breach.normalize_service(service), found)
        self.history_changed.emit("leak")
        return found

    def run_leak_monitor(self, force: bool = False) -> int:
        """Re-check watched e-mails and services; notify on *new* breaches only."""
        if not self.setting("leak_monitor") and not force:
            return 0
        new_total = 0
        for target in self.db.watched_targets():
            if not force and target.get("last_checked") and \
                    time.time() - target["last_checked"] < LEAK_INTERVAL:
                continue
            try:
                if target["kind"] == "email":
                    time.sleep(1.5)  # stay within the free API rate limit
                    found, _source = breach.check_email(target["value"],
                                                  self.api_keys().get("hibp") or None)
                else:
                    found = self.catalog.for_service(target["value"])
            except breach.BreachError as exc:
                log.info("leak monitor: %s", exc)
                continue
            names = [b["name"] for b in found]
            known = set(target["known"])
            fresh = [n for n in names if n not in known]
            first_check = target.get("last_checked") is None
            self.db.update_watched_target(target["id"], names)
            if fresh and not first_check:
                new_total += len(fresh)
                self.notify("warning", _(T_LEAK),
                            _("Nouvelle fuite détectée pour {target} : {names}. Change le mot de"
                              " passe concerné.", target=target["value"],
                              names=", ".join(fresh[:3])),
                            "leak")
        self.history_changed.emit("leak")
        return new_total

    # ================================================================== feed
    def update_feed_if_needed(self, force: bool = False) -> None:
        if self.closed or (not force and not self.feed.needs_update()):
            return

        def job():
            try:
                n = self.feed.update()
                self.url_scanner.clear_cache()
                self.feed_updated.emit(_("{n} sites de phishing actifs chargés", n=n))
            except Exception as exc:
                self.feed_updated.emit(_("Échec de mise à jour : {error}", error=exc))
            self.protection_changed.emit()

        self.pool.submit(job)

    # =========================================================== async tasks
    def run_async(self, fn: Callable, callback: Callable[[Any, Exception | None], None],
                  *args, **kwargs) -> Future | None:
        """Run *fn* in the pool and call ``callback(result, error)`` on the UI thread."""
        if self.closed:
            return None
        def job():
            try:
                result = fn(*args, **kwargs)
                self.task_done.emit(callback, result, None)
            except Exception as exc:  # delivered to the UI
                log.exception("task failed")
                self.task_done.emit(callback, None, exc)

        return self.pool.submit(job)

    @Slot(object, object, object)
    def _dispatch_task(self, callback, result, error) -> None:
        # bound slot of a main-thread QObject -> always runs on the UI thread
        if callback:
            callback(result, error)

    # ============================================================== startup
    @staticmethod
    def autostart_enabled() -> bool:
        return autostart.is_enabled()

    @staticmethod
    def set_autostart(enabled: bool) -> None:
        autostart.set_enabled(enabled)
