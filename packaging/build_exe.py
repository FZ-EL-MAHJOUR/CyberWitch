"""Build the distributable CyberWitch for Windows (made by Fatima Zahra).

    python packaging/build_exe.py

Produces in dist/:
    CyberWitch/                       the application folder (CyberWitch.exe + _internal)
    CyberWitch-1.0.0-Windows.zip      the same folder, zipped, ready to share
    CyberWitch-Extension-1.0.0.zip    the browser extension (for the Chrome Web Store)
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cyberwitch import __version__  # noqa: E402

DIST = ROOT / "dist"
APP_DIR = DIST / "CyberWitch"

GUIDE = """CyberWitch {v} - You browse. We protect.
Made by Fatima Zahra
=====================================================

ENGLISH
-------
1. Extract this whole ZIP to a folder (right-click > Extract All).
   Do not run CyberWitch.exe from inside the ZIP.
2. Double-click CyberWitch.exe.
   If Windows shows "Windows protected your PC": click "More info" then "Run anyway"
   (the application is not signed with a paid certificate).
3. Browser extension (Chrome / Edge / Brave):
   - open chrome://extensions (or edge://extensions)
   - turn on "Developer mode"
   - click "Load unpacked" and select the "extension" folder next to CyberWitch.exe
4. Closing the window keeps the protection running: CyberWitch stays in the
   notification area (pumpkin icon near the clock). Use "Quit" in its menu to stop it.

No installation and no Python needed. Windows 10 or 11 (64-bit).
Your data is stored in %LOCALAPPDATA%\\CyberWitch.

FRANCAIS
--------
1. Extrayez tout le ZIP dans un dossier (clic droit > Extraire tout).
   Ne lancez pas CyberWitch.exe depuis l'interieur du ZIP.
2. Double-cliquez sur CyberWitch.exe.
   Si Windows affiche "Windows a protege votre ordinateur" : cliquez sur
   "Informations complementaires" puis "Executer quand meme"
   (l'application n'est pas signee avec un certificat payant).
3. Extension navigateur (Chrome / Edge / Brave) :
   - ouvrez chrome://extensions (ou edge://extensions)
   - activez le "Mode developpeur"
   - cliquez sur "Charger l'extension non empaquetee" et choisissez le dossier
     "extension" situe a cote de CyberWitch.exe
4. Fermer la fenetre ne coupe pas la protection : CyberWitch reste dans la zone de
   notification (citrouille pres de l'horloge). Utilisez "Quitter" dans son menu.

Aucune installation ni Python necessaire. Windows 10 ou 11 (64 bits).
La langue se change dans Parametres > Profil & langue (English / Francais).
"""


def zip_dir(src: Path, dest: Path, arc_root: str | None) -> None:
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                rel = p.relative_to(src).as_posix()
                z.write(p, f"{arc_root}/{rel}" if arc_root else rel)
    with zipfile.ZipFile(dest) as z:  # verify the finished archive
        bad = z.testzip()
        if bad:
            raise RuntimeError(f"corrupted entry in {dest.name}: {bad}")


def main() -> None:
    for d in (DIST, ROOT / "build"):
        shutil.rmtree(d, ignore_errors=True)
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
                    "--distpath", str(DIST), "--workpath", str(ROOT / "build"),
                    str(ROOT / "packaging" / "CyberWitch.spec")], check=True)

    shutil.copytree(ROOT / "extension", APP_DIR / "extension")
    (APP_DIR / "README - LISEZ-MOI.txt").write_text(GUIDE.format(v=__version__),
                                                    encoding="utf-8")

    app_zip = DIST / f"CyberWitch-{__version__}-Windows.zip"
    zip_dir(APP_DIR, app_zip, "CyberWitch")
    ext_zip = DIST / f"CyberWitch-Extension-{__version__}.zip"
    zip_dir(ROOT / "extension", ext_zip, None)  # manifest.json at the root (store rule)

    size = sum(p.stat().st_size for p in APP_DIR.rglob("*") if p.is_file())
    print(f"\nApplication folder : {APP_DIR}  ({size / 1e6:.0f} MB)")
    print(f"Application ZIP    : {app_zip}  ({app_zip.stat().st_size / 1e6:.0f} MB)")
    print(f"Extension ZIP      : {ext_zip}  ({ext_zip.stat().st_size / 1e3:.0f} KB)")


if __name__ == "__main__":
    main()
