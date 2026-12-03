"""Integration tests: core + local API + quarantine + downloads guardian (no network)."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

_HOME = tempfile.mkdtemp(prefix="cw-test-home-")
os.environ["CYBERWITCH_HOME"] = _HOME
os.environ["CYBERWITCH_PORT"] = "0"  # random free port

from qt_app import get_app  # noqa: E402


from cyberwitch.core import Core  # noqa: E402

APP = get_app()


def request(port: int, path: str, body: dict | None = None, headers: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                 method="POST" if body is not None else "GET")
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {"X-CyberWitch-Client": "extension"}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None


class CoreServicesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="cw-test-"))
        cls.core = Core(db_path=cls.tmp / "test.db", start_services=False)
        cls.core.set_setting("use_defender", False)  # keep tests fast and deterministic
        cls.core.set_setting("feed_auto", False)
        assert cls.core.api.start()
        cls.port = cls.core.api.port
        cls.notes = []
        cls.core.notification_created.connect(cls.notes.append)

    @classmethod
    def tearDownClass(cls):
        cls.core.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)
        shutil.rmtree(_HOME, ignore_errors=True)

    # ------------------------------------------------------------------ API
    def test_api_status(self):
        code, data = request(self.port, "/api/status")
        self.assertEqual(code, 200)
        self.assertEqual(data["app"], "CyberWitch")

    def test_api_requires_header(self):
        code, _ = request(self.port, "/api/status", headers={"X-Other": "1"})
        self.assertEqual(code, 403)

    def test_api_rejects_web_origin(self):
        code, _ = request(self.port, "/api/check-url", {"url": "https://example.com"},
                          {"X-CyberWitch-Client": "extension", "Origin": "https://evil.example"})
        self.assertEqual(code, 403)

    def test_api_accepts_extension_origin(self):
        code, data = request(self.port, "/api/check-url", {"url": "https://www.wikipedia.org"},
                             {"X-CyberWitch-Client": "extension",
                              "Origin": "chrome-extension://abcdefghijklmnop"})
        self.assertEqual(code, 200)
        self.assertEqual(data["verdict"], "clean")

    def test_api_dangerous_site_notifies(self):
        self.core.url_scanner.keys = lambda: {}  # offline
        code, data = request(self.port, "/api/check-url",
                             {"url": "http://paypal.com.secure-login.verify-account.top/login"})
        self.assertEqual(code, 200)
        self.assertEqual(data["verdict"], "dangerous")
        self.assertTrue(data["reasons"])
        APP.processEvents()
        self.assertTrue(any(n["title"] == "A haunted website detected!" for n in self.notes))
        self.assertTrue(self.core.extension_connected())

    def test_api_bad_body(self):
        code, _ = request(self.port, "/api/check-url", {"nope": 1})
        self.assertEqual(code, 400)

    # ------------------------------------------------------------ quarantine
    def test_quarantine_roundtrip(self):
        f = self.tmp / "invoice.pdf.exe"
        content = b"MZ" + os.urandom(256)
        f.write_bytes(content)
        res, scan_id = self.core.scan_file(f, "manual", online=False)
        self.assertEqual(res.verdict, "dangerous")
        item = self.core.quarantine_scan(scan_id)
        self.assertFalse(f.exists())
        stored = Path(self.core.db.get_quarantine(item)["stored_path"])
        self.assertTrue(stored.exists())
        self.assertNotEqual(stored.read_bytes(), content)  # neutralised on disk
        restored = self.core.restore_quarantine(item)
        self.assertEqual(Path(restored).read_bytes(), content)
        Path(restored).unlink()

    def test_stats(self):
        st = self.core.db.stats()
        for key in ("threats", "files_scanned", "suspicious_sites", "quarantined"):
            self.assertIn(key, st)

    # ----------------------------------------------------- downloads guardian
    def test_download_guardian_detects_new_file(self):
        watched = self.tmp / "Downloads"
        watched.mkdir()
        scanned: list[Path] = []
        original = self.core._on_download
        self.core.watcher.on_file = lambda p: (scanned.append(p), original(p))
        self.core.set_setting("watch_folders", [str(watched)])
        self.core.set_setting("watch_enabled", True)
        self.assertTrue(self.core.watcher.running)
        # simulate a browser download: temp file then rename
        part = watched / "facture.pdf.crdownload"
        part.write_bytes(b"%PDF-1.7\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>"
                         b" /Launch\n%%EOF")
        part.rename(watched / "facture.pdf")
        deadline = time.time() + 15
        while time.time() < deadline and not scanned:
            time.sleep(0.2)
        self.assertTrue(scanned, "the guardian did not pick up the new file")
        self.assertEqual(scanned[0].name, "facture.pdf")
        deadline = time.time() + 5
        while time.time() < deadline and not any(
                r["origin"] == "watcher" for r in self.core.db.file_history(10)):
            time.sleep(0.1)
        row = next(r for r in self.core.db.file_history(10) if r["origin"] == "watcher")
        self.assertEqual(row["verdict"], "dangerous")
        self.core.set_setting("watch_enabled", False)


if __name__ == "__main__":
    unittest.main()
