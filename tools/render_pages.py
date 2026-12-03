"""Render every page of CyberWitch to PNG files (visual QA / documentation screenshots).

Uses a temporary, isolated data folder and real engine results.

    python tools/render_pages.py OUTPUT_DIR [en|fr]
"""
from __future__ import annotations

import os
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("CYBERWITCH_HOME", tempfile.mkdtemp(prefix="cw-render-"))
os.environ.setdefault("CYBERWITCH_PORT", "47999")


def main(out: Path, lang: str = "en") -> None:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    from cyberwitch.core import Core
    from cyberwitch.i18n import _
    from cyberwitch.engines.phishing import sample_message
    from cyberwitch.ui.onboarding import OnboardingDialog
    from cyberwitch.ui import theme
    from cyberwitch.ui.main_window import MainWindow

    app = QApplication(sys.argv[:1])
    app.setFont(theme.sans(10))
    app.setStyleSheet(theme.stylesheet())
    core = Core(start_services=False)
    core.set_setting("language", lang)
    core.api.start()
    core.set_setting("user_name", "Fatima Zahra")
    core.set_setting("onboarded", True)
    core.set_setting("watch_folders", [tempfile.gettempdir()])
    core.apply_watcher()

    work = Path(tempfile.mkdtemp(prefix="cw-samples-"))
    for url in ("https://www.wikipedia.org", "http://paypal.com.secure-login.verify-account.top/login",
                "https://paypa1.com/signin", "amazon-verify.web.app/login"):
        core.check_url(url, "manual", online=False)
    pdf = work / "facture_novembre.pdf"
    pdf.write_bytes(b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >>"
                    b" /Launch /F (cmd.exe) >>\nendobj\n%%EOF")
    core.scan_file(pdf, "watcher", online=False)
    note = work / "notes_cours.txt"
    note.write_text("Révisions Python : listes, dictionnaires, fonctions.", "utf-8")
    core.scan_file(note, "manual", online=False)
    z = work / "photos_vacances.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("IMG_2024.jpg.exe", b"MZ" + b"\0" * 64)
    core.scan_file(z, "watcher", online=False)
    core.analyse_message(sample_message())

    out.mkdir(parents=True, exist_ok=True)
    dlg = OnboardingDialog(core)
    dlg.show()
    app.processEvents()
    dlg.grab().save(str(out / "onboarding.png"))
    dlg.close()

    win = MainWindow(core)
    win.resize(1440, 900)
    win.show()
    out.mkdir(parents=True, exist_ok=True)
    keys = list(win.pages)

    def shoot(i=0):
        if i >= len(keys):
            # sample result views
            win.open_page("website", animate=False)
            win.pages["website"].input.setText("http://paypal.com.secure-login.verify-account.top/login")
            res = core.check_url("http://paypal.com.secure-login.verify-account.top/login",
                                 "manual", online=False)
            win.pages["website"].show_result(res.to_dict())
            QTimer.singleShot(300, lambda: (win.grab().save(str(out / "website_result.png")),
                                            phishing()))
            return
        win.open_page(keys[i], animate=False)
        QTimer.singleShot(350, lambda: (win.grab().save(str(out / f"{i:02d}_{keys[i]}.png")),
                                        shoot(i + 1)))

    def phishing():
        win.open_page("phishing", animate=False)
        page = win.pages["phishing"]
        page.editor.setPlainText(sample_message())
        page._done(core.phishing.analyse(sample_message()), None)
        QTimer.singleShot(300, lambda: (page.verticalScrollBar().setValue(380),
                                        QTimer.singleShot(200, files)))

    def files():
        win.grab().save(str(out / "phishing_result.png"))
        win.open_page("files", animate=False)
        page = win.pages["files"]
        res, sid = core.scan_file(pdf, "manual", online=False)
        d = res.to_dict()
        d["id"], d["path"] = sid, res.target
        page.show_result(d)
        QTimer.singleShot(300, lambda: (page.verticalScrollBar().setValue(330),
                                        QTimer.singleShot(200, toast)))

    def toast():
        win.grab().save(str(out / "files_result.png"))
        note = core.db.notifications(limit=50)
        pdf_note = next(n for n in note if "pdf" in n["message"])
        t = win.notifier.show(pdf_note, [(_("Mettre en quarantaine"), "Danger", lambda: None),
                                         (_("Voir les détails"), "Ghost", lambda: None)], 30,
                              sound=False)
        QTimer.singleShot(900, lambda: (t.grab().save(str(out / "toast.png")), finish()))

    def finish():
        win.quit_app()  # same path as the tray's "Quit" (the window otherwise hides to tray)

    QTimer.singleShot(500, shoot)
    app.exec()
    core.shutdown()


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "screenshots"),
         sys.argv[2] if len(sys.argv) > 2 else "en")
