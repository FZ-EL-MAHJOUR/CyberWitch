"""Application-wide constants and filesystem locations."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from . import __version__

APP_NAME = "CyberWitch"
APP_ID = "CyberWitch.Guardian"
VERSION = __version__
TAGLINE = "You browse. We protect."
AUTHOR = "Fatima Zahra"
COPYRIGHT = f"© 2026 {AUTHOR}"
USER_AGENT = f"CyberWitch/{VERSION} (+desktop security assistant)"

# Local API used by the browser extension. Bound to loopback only.
API_HOST = "127.0.0.1"
API_PORT = int(os.environ.get("CYBERWITCH_PORT", "47474"))

# Network timeout (seconds) for every external reputation service.
NET_TIMEOUT = 6.0

# When packaged with PyInstaller (CyberWitch.exe), bundled read-only files live in
# sys._MEIPASS and the user-visible files (the browser extension) next to the .exe.
FROZEN = bool(getattr(sys, "frozen", False))
if FROZEN:
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    INSTALL_DIR = Path(sys.executable).resolve().parent
    PKG_DIR = BUNDLE_DIR / "cyberwitch"
else:
    PKG_DIR = Path(__file__).resolve().parent
    INSTALL_DIR = PKG_DIR.parent
PROJECT_DIR = INSTALL_DIR
ASSETS_DIR = PKG_DIR / "assets"
IMAGES_DIR = ASSETS_DIR / "images"
SOUNDS_DIR = ASSETS_DIR / "sounds"
EXTENSION_DIR = INSTALL_DIR / "extension"


def _default_data_dir() -> Path:
    override = os.environ.get("CYBERWITCH_HOME")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_NAME
    return Path.home() / ".cyberwitch"


DATA_DIR = _default_data_dir()
DB_PATH = DATA_DIR / "cyberwitch.db"
QUARANTINE_DIR = DATA_DIR / "quarantine"
CACHE_DIR = DATA_DIR / "cache"
LOG_PATH = DATA_DIR / "cyberwitch.log"


def ensure_dirs() -> None:
    for d in (DATA_DIR, QUARANTINE_DIR, CACHE_DIR):
        d.mkdir(parents=True, exist_ok=True)


def image(name: str) -> str:
    """Absolute path of a bundled image (as str, convenient for Qt)."""
    return str(IMAGES_DIR / name)


def sound(name: str) -> str:
    return str(SOUNDS_DIR / name)


def default_downloads_dir() -> Path:
    """Best effort location of the user's Downloads folder."""
    if sys.platform == "win32":
        try:
            import winreg

            key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                value, _type = winreg.QueryValueEx(k, "{374DE290-123F-4565-9164-39C4925E467B}")
                if value and Path(value).exists():
                    return Path(value)
        except OSError:
            pass
    return Path.home() / "Downloads"
