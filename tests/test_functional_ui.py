"""Functional test of the real interface (offscreen): every feature, in English then French.

Runs the actual MainWindow / pages / tray controller against an isolated data
folder, clicks through the main flows and switches the language live through
the Settings page, failing on any exception raised inside Qt slots.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

_HOME = tempfile.mkdtemp(prefix="cw-func-home-")
os.environ["CYBERWITCH_HOME"] = _HOME
os.environ["CYBERWITCH_PORT"] = "0"

from qt_app import get_app  # noqa: E402

from PySide6.QtCore import QCoreApplication, QEvent  # noqa: E402
from shiboken6 import isValid  # noqa: E402

from cyberwitch import i18n  # noqa: E402

APP = get_app()
ERRORS: list[str] = []


def _hook(exc_type, exc, tb):  # exceptions raised inside Qt slots land here
    import traceback

    ERRORS.append("".join(traceback.format_exception(exc_type, exc, tb)))


sys.excepthook = _hook


def wait_until(cond, timeout: float = 30.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        APP.processEvents()
        if cond():
            return True
        time.sleep(0.02)
    APP.processEvents()
    return cond()


def flush_deletes() -> None:
    for _i in range(3):
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        APP.processEvents()


PDF_WITH_AUTO_JS = (b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >>"
                    b" /Launch /F (cmd.exe) >>\nendobj\n%%EOF")
DANGEROUS_URL = "http://paypal.com.secure-login.verify-account.top/login"


class FunctionalUiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cyberwitch.app import UiController
        from cyberwitch.core import Core
        from cyberwitch.ui import theme

        APP.setStyleSheet(theme.stylesheet())
        cls.work = Path(tempfile.mkdtemp(prefix="cw-func-"))
        cls.core = Core(start_services=False)
        cls.core.set_setting("feed_auto", False)
        cls.core.set_setting("popups", False)  # no on-screen toasts during the test
        cls.core.set_setting("onboarded", True)
        cls.core.set_setting("user_name", "Fatima Zahra")
        cls.core.api.start()
        cls.ui = UiController(cls.core, show_tray=False)
        cls.ui.window.show()

    @classmethod
    def tearDownClass(cls):
        cls.core.set_setting("watch_enabled", False)
        cls.ui.window.discard()
        flush_deletes()
        cls.core.shutdown()
        i18n.set_language(i18n.DEFAULT_LANGUAGE)
        shutil.rmtree(cls.work, ignore_errors=True)
        shutil.rmtree(_HOME, ignore_errors=True)

    def setUp(self):
        ERRORS.clear()

    def tearDown(self):
        self.assertEqual(ERRORS, [], "exception(s) raised inside the interface:\n" + "\n".join(ERRORS))

    # ----------------------------------------------------------- helpers
    @property
    def win(self):
        return self.ui.window

    def check_url(self, url: str) -> dict:
        page = self.win.pages["website"]
        self.win.open_page("website", animate=False)
        page.input.setText(url)
        before = self.core.db.scalar("SELECT COUNT(*) FROM url_checks")
        page.run_check()
        self.assertTrue(wait_until(lambda: page.go.isEnabled() and page.verdict.isVisible()))
        self.assertEqual(self.core.db.scalar("SELECT COUNT(*) FROM url_checks"), before + 1)
        return {"headline": page.verdict.headline.text(),
                "findings": [r["findings"] for r in self.core.db.url_history(1)][0]}

    def scan_file(self, name: str, data: bytes) -> Path:
        path = self.work / name
        path.write_bytes(data)
        page = self.win.pages["files"]
        self.win.open_page("files", animate=False)
        page.scan(str(path))
        self.assertTrue(wait_until(lambda: page.drop.isEnabled() and page.result_card.isVisible(),
                                   timeout=120))
        return path

    def switch_language(self, code: str) -> None:
        old = self.win
        self.win.open_page("settings", animate=False)
        combo = self.win.pages["settings"].lang
        combo.setCurrentIndex(combo.findData(code))
        self.assertTrue(wait_until(lambda: self.ui.window is not old))
        flush_deletes()
        self.assertFalse(isValid(old), "the previous window must be destroyed")
        self.assertEqual(i18n.language(), code)
        self.assertEqual(self.core.setting("language"), code)

    # ------------------------------------------------------------- tests
    def test_1_english_by_default(self):
        self.assertEqual(i18n.language(), "en")
        nav = [b.text() for b in self.win.nav.values()]
        self.assertIn("Website Protection", nav)
        self.assertIn("Data Leaks", nav)
        self.assertIn("Settings", nav)
        dash = self.win.pages["dashboard"]
        self.assertIn("Welcome to CyberWitch", dash.hero.greeting.text())
        self.assertIn("Fatima Zahra", dash.hero.greeting.text())
        self.assertEqual(dash.s_threats.caption.text(), "Threats detected")
        self.assertEqual(self.ui.tray.a_open.text(), "Open CyberWitch")

    def test_2_english_flows(self):
        res = self.check_url(DANGEROUS_URL)
        self.assertEqual(res["headline"], "Danger!")
        self.assertTrue(any("impersonation" in f["title"] for f in res["findings"]), res)

        path = self.scan_file("invoice.pdf", PDF_WITH_AUTO_JS)
        files = self.win.pages["files"]
        self.assertEqual(files.verdict.headline.text(), "A cursed document has been detected!")
        self.assertEqual(files.meta_labels["Type"].text(), "PDF document")
        files.quarantine()
        self.assertFalse(path.exists(), "the file must be moved to quarantine")
        self.assertTrue(wait_until(lambda: self.win.pages["malware"].qtable.rowCount() == 1))

        phishing = self.win.pages["phishing"]
        self.win.open_page("phishing", animate=False)
        from cyberwitch.engines.phishing import sample_message

        phishing.editor.setPlainText(sample_message())
        self.assertIn("Dear customer", phishing.editor.toPlainText())
        phishing.run()
        self.assertTrue(wait_until(lambda: phishing.result.isVisible()))
        self.assertEqual(phishing.verdict.headline.text(),
                         "The witch is trying to steal your identity!")
        self.assertTrue(phishing.boxes["links"].count.text() not in ("", "OK"))

        notes = self.core.db.notifications()
        self.assertTrue(any(n["title"] == "The threat has been defeated!" for n in notes))
        self.win.open_page("notifications", animate=False)
        self.assertIn("alert(s)", self.win.pages["notifications"].count.text())
        self.win.open_page("dashboard", animate=False)
        self.assertNotEqual(self.win.pages["dashboard"].s_threats.value.text(), "0")

    def test_3_switch_to_french_live(self):
        self.switch_language("fr")
        nav = [b.text() for b in self.win.nav.values()]
        self.assertIn("Fuites de données", nav)
        self.assertIn("Paramètres", nav)
        self.assertIs(self.win.stack.currentWidget(), self.win.pages["settings"],
                      "the user stays on the Settings page")
        self.assertEqual(self.ui.tray.a_open.text(), "Ouvrir CyberWitch")
        self.assertEqual(self.win.pages["dashboard"].s_threats.caption.text(),
                         "Menaces détectées")
        # signals emitted after the rebuild must only reach live widgets
        self.core.notify("warning", "A monster is hiding!", "test", "malware")
        self.core.stats_changed.emit()
        self.core.protection_changed.emit()
        APP.processEvents()

    def test_4_french_flows(self):
        res = self.check_url("http://185.12.44.3/bank/login.php")
        self.assertEqual(res["headline"], "Danger !")
        self.assertTrue(any(f["title"] == "Adresse IP au lieu d'un nom de domaine"
                            for f in res["findings"]))
        self.scan_file("rapport.pdf.exe", b"MZ" + b"\0" * 300)
        files = self.win.pages["files"]
        self.assertEqual(files.meta_labels["Type"].text(), "Programme Windows")
        titles = [f["title"] for f in self.core.db.file_history(1)[0]["findings"]]
        self.assertIn("Double extension trompeuse", titles)

        from cyberwitch.engines.phishing import sample_message

        self.assertIn("Cher client", sample_message())
        data = self.core.api_check_url(DANGEROUS_URL)  # what the browser extension receives
        self.assertEqual(data["lang"], "fr")
        self.assertEqual(data["verdict"], "dangerous")
        self.assertTrue(data["reasons"][0]["title"].startswith("Usurpation"))

    def test_5_downloads_guardian_in_french(self):
        watched = self.work / "Downloads"
        watched.mkdir(exist_ok=True)
        self.core.set_setting("watch_folders", [str(watched)])
        self.core.set_setting("watch_enabled", True)
        self.assertTrue(self.core.watcher.running)
        before = len(self.core.db.notifications(limit=500))
        part = watched / "facture.pdf.crdownload"
        part.write_bytes(PDF_WITH_AUTO_JS)
        part.rename(watched / "facture.pdf")
        self.assertTrue(wait_until(
            lambda: len(self.core.db.notifications(limit=500)) > before, timeout=120))
        note = self.core.db.notifications(limit=1)[0]
        self.assertEqual(note["title"], "A cursed document has been detected!")
        self.assertIn("facture.pdf", note["message"])
        self.assertTrue(wait_until(lambda: self.win.pages["malware"].dtable.rowCount() >= 1))
        self.core.set_setting("watch_enabled", False)

    def test_6_switch_back_to_english(self):
        self.switch_language("en")
        nav = [b.text() for b in self.win.nav.values()]
        self.assertIn("Data Leaks", nav)
        self.assertEqual(self.ui.tray.a_quit.text(), "Quit CyberWitch")
        self.paint_every_page()

    def test_7_every_page_paints_in_both_languages(self):
        for lang in ("fr", "en"):
            self.switch_language(lang)
            self.paint_every_page()

    def test_8_alert_pumpkin_and_sound_per_level(self):
        """Each severity shows its own pumpkin and has its own sound file."""
        from cyberwitch import config
        from cyberwitch.ui import notifier

        for level in ("danger", "warning", "protected"):
            image = config.image(notifier.LEVEL_IMAGE[level])
            sound = config.sound(notifier.LEVEL_SOUND[level])
            self.assertTrue(os.path.exists(image), image)
            self.assertTrue(os.path.exists(sound), sound)
            toast = self.win.notifier.show({"level": level, "title": "A monster is hiding!",
                                            "message": "test"}, [], 5, sound=False)
            APP.processEvents()
            self.assertFalse(toast._pumpkin.isNull(), level)
            self.assertFalse(toast.grab().isNull(), level)
            toast.dismiss()
        flush_deletes()

    def paint_every_page(self):
        """Open and really render every page (custom paintEvent code included)."""
        for key, page in self.win.pages.items():
            self.win.open_page(key, animate=False)
            APP.processEvents()
            self.assertFalse(self.win.grab().isNull(), key)
            page.verticalScrollBar().setValue(page.verticalScrollBar().maximum())
            self.win.grab()
            page.verticalScrollBar().setValue(0)
        APP.processEvents()


if __name__ == "__main__":
    unittest.main()
