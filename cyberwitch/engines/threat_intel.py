"""Threat-intelligence sources.

* Built-in, no key needed: the OpenPhish community feed (list of active
  phishing URLs), cached in the local database and refreshed periodically.
* Optional, enabled when the user configures an API key in Settings:
  Google Safe Browsing v4, VirusTotal v3, abuse.ch URLhaus & MalwareBazaar.

No key is ever hard-coded. Each lookup returns a small dict or raises
:class:`IntelError`, and callers record the outcome as a transparent Source.
"""
from __future__ import annotations

import base64
import logging
import threading
import time
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

import requests

from ..config import NET_TIMEOUT, USER_AGENT
from ..i18n import _
from .domains import is_reputable, platform_of, registrable_domain

log = logging.getLogger(__name__)

OPENPHISH_FEEDS = [
    "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "https://openphish.com/feed.txt",
]
FEED_SOURCE = "OpenPhish"
FEED_MAX_AGE = 6 * 3600


class IntelError(Exception):
    """A reputation service could not be queried."""


def normalize_url(url: str) -> str:
    """Canonical form used to compare URLs with feed entries."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url.strip().lower()
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower().rstrip(".")
    port = f":{parts.port}" if parts.port and parts.port not in (80, 443) else ""
    path = parts.path or "/"
    if path != "/" and path.endswith("/"):
        path = path[:-1]
    return urlunsplit((scheme, host + port, path, parts.query, ""))


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    return s


class FeedStore:
    """In-memory index of feed URLs/hosts, persisted in SQLite."""

    def __init__(self, db):
        self.db = db
        self._lock = threading.Lock()
        self._urls: set[str] = set()
        self._hosts: set[str] = set()
        self.reload()

    def reload(self) -> None:
        entries = self.db.feed_entries()
        urls, hosts = set(), set()
        for url, host in entries:
            urls.add(url)
            if host and not is_reputable(host) and host != platform_of(host):
                hosts.add(host)
        with self._lock:
            self._urls, self._hosts = urls, hosts

    @property
    def size(self) -> int:
        return len(self._urls)

    @property
    def updated_at(self) -> float | None:
        return self.db.get_setting("feed_updated_at")

    def needs_update(self) -> bool:
        ts = self.updated_at
        return not ts or time.time() - ts > FEED_MAX_AGE

    def update(self, fetch: Callable[[str], str] | None = None) -> int:
        """Download the feed and replace the stored entries. Returns the entry count."""
        fetch = fetch or self._fetch
        last_error: Exception | None = None
        for feed_url in OPENPHISH_FEEDS:
            try:
                text = fetch(feed_url)
            except Exception as exc:  # network errors, HTTP errors
                last_error = exc
                continue
            entries = []
            for line in text.splitlines():
                line = line.strip()
                if not line.startswith(("http://", "https://")):
                    continue
                norm = normalize_url(line)
                host = (urlsplit(norm).hostname or "").lower()
                if host:
                    entries.append((norm, host))
            if len(entries) < 10:  # an error page, not a feed
                last_error = IntelError(_("flux vide ou invalide ({url})", url=feed_url))
                continue
            self.db.replace_feed(FEED_SOURCE, entries)
            self.db.set_setting("feed_updated_at", time.time())
            self.reload()
            log.info("OpenPhish feed updated: %d entries", len(entries))
            return len(entries)
        raise IntelError(_("mise à jour impossible : {error}", error=last_error))

    @staticmethod
    def _fetch(url: str) -> str:
        r = _session().get(url, timeout=20)
        r.raise_for_status()
        return r.text

    def lookup(self, url: str) -> str | None:
        """Return 'url' for an exact match, 'host' for a host match, else None."""
        norm = normalize_url(url)
        host = (urlsplit(norm).hostname or "").lower()
        with self._lock:
            if norm in self._urls or norm.rstrip("/") in self._urls:
                return "url"
            if host and host in self._hosts:
                return "host"
        return None


# --------------------------------------------------------------------------
# Optional API services
# --------------------------------------------------------------------------

def google_safe_browsing(url: str, api_key: str) -> dict:
    body = {
        "client": {"clientId": "cyberwitch", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        r = _session().post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": api_key}, json=body, timeout=NET_TIMEOUT)
    except requests.RequestException as exc:
        raise IntelError(str(exc)) from exc
    if r.status_code != 200:
        raise IntelError(f"HTTP {r.status_code}")
    matches = r.json().get("matches", [])
    return {"match": bool(matches), "threats": sorted({m.get("threatType", "") for m in matches})}


def _vt_headers(api_key: str) -> dict:
    return {"x-apikey": api_key, "User-Agent": USER_AGENT}


def virustotal_url(url: str, api_key: str) -> dict:
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                         headers=_vt_headers(api_key), timeout=NET_TIMEOUT)
    except requests.RequestException as exc:
        raise IntelError(str(exc)) from exc
    if r.status_code == 404:
        return {"known": False}
    if r.status_code != 200:
        raise IntelError(f"HTTP {r.status_code}")
    stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
    return {"known": True, "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0), "harmless": stats.get("harmless", 0)}


def virustotal_file(sha256: str, api_key: str) -> dict:
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}",
                         headers=_vt_headers(api_key), timeout=NET_TIMEOUT)
    except requests.RequestException as exc:
        raise IntelError(str(exc)) from exc
    if r.status_code == 404:
        return {"known": False}
    if r.status_code != 200:
        raise IntelError(f"HTTP {r.status_code}")
    attrs = r.json()["data"]["attributes"]
    stats = attrs.get("last_analysis_stats", {})
    names = [v.get("result") for v in attrs.get("last_analysis_results", {}).values()
             if v.get("category") == "malicious" and v.get("result")]
    return {"known": True, "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "label": attrs.get("popular_threat_classification", {}).get(
                "suggested_threat_label") or (names[0] if names else "")}


def virustotal_upload(path: str, api_key: str, wait_seconds: int = 90) -> dict:
    """Upload a file (explicit user consent required by the caller) and wait for the report."""
    import os

    if os.path.getsize(path) > 32 * 1024 * 1024:
        raise IntelError(_("fichier trop volumineux pour l'envoi direct (max 32 Mo)"))
    try:
        with open(path, "rb") as fh:
            r = requests.post("https://www.virustotal.com/api/v3/files",
                              headers=_vt_headers(api_key),
                              files={"file": (os.path.basename(path), fh)}, timeout=120)
        if r.status_code != 200:
            raise IntelError(f"HTTP {r.status_code}")
        analysis_id = r.json()["data"]["id"]
        deadline = time.time() + wait_seconds
        while time.time() < deadline:
            a = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                             headers=_vt_headers(api_key), timeout=NET_TIMEOUT)
            if a.status_code == 200:
                attrs = a.json()["data"]["attributes"]
                if attrs.get("status") == "completed":
                    stats = attrs.get("stats", {})
                    return {"completed": True, "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "undetected": stats.get("undetected", 0)}
            time.sleep(6)
        return {"completed": False}
    except requests.RequestException as exc:
        raise IntelError(str(exc)) from exc


def urlhaus_lookup(url: str, auth_key: str) -> dict:
    try:
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url},
                          headers={"Auth-Key": auth_key, "User-Agent": USER_AGENT},
                          timeout=NET_TIMEOUT)
    except requests.RequestException as exc:
        raise IntelError(str(exc)) from exc
    if r.status_code != 200:
        raise IntelError(f"HTTP {r.status_code}")
    data = r.json()
    status = data.get("query_status")
    if status == "ok":
        return {"match": True, "threat": data.get("threat", ""),
                "url_status": data.get("url_status", "")}
    if status == "no_results":
        return {"match": False}
    raise IntelError(str(status))


def malwarebazaar_lookup(sha256: str, auth_key: str) -> dict:
    try:
        r = requests.post("https://mb-api.abuse.ch/api/v1/",
                          data={"query": "get_info", "hash": sha256},
                          headers={"Auth-Key": auth_key, "User-Agent": USER_AGENT},
                          timeout=NET_TIMEOUT)
    except requests.RequestException as exc:
        raise IntelError(str(exc)) from exc
    if r.status_code != 200:
        raise IntelError(f"HTTP {r.status_code}")
    data = r.json()
    status = data.get("query_status")
    if status == "ok":
        info = (data.get("data") or [{}])[0]
        return {"match": True, "signature": info.get("signature") or "",
                "file_type": info.get("file_type") or ""}
    if status in ("hash_not_found", "no_results"):
        return {"match": False}
    raise IntelError(str(status))


__all__ = [
    "FeedStore", "IntelError", "normalize_url", "google_safe_browsing", "virustotal_url",
    "virustotal_file", "virustotal_upload", "urlhaus_lookup", "malwarebazaar_lookup",
    "registrable_domain",
]
