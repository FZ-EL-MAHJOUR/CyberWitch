"""Line icon set drawn for CyberWitch (24×24, stroke based, recoloured at runtime)."""
from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

PATHS: dict[str, str] = {
    "home": '<path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6.5H9V21H4a1 1 0 0 1-1-1z"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/>'
             '<path d="M3.5 9h17M3.5 15h17"/>',
    "folder": '<path d="M3 7a2 2 0 0 1 2-2h4.2l2 2.2H19a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "file": '<path d="M6 2.5h8l5.5 5.5v12a1.5 1.5 0 0 1-1.5 1.5H6A1.5 1.5 0 0 1 4.5 20V4A1.5 1.5 0 0 1 6 2.5z"/>'
            '<path d="M13.5 2.5V8.5h6"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2.2"/><path d="m3.5 7 8.5 6.2L20.5 7"/>',
    "hook": '<rect x="3" y="9" width="13" height="10" rx="2"/><path d="m3.5 10.5 6 4.5 6-4.5"/>'
            '<path d="M19.5 3v8.5a2 2 0 0 1-4 0V10"/>',
    "shield": '<path d="M12 2.5 19.5 5.5v6c0 4.8-3.2 8.6-7.5 10.2C7.7 20.1 4.5 16.3 4.5 11.5v-6z"/>',
    "shield-check": '<path d="M12 2.5 19.5 5.5v6c0 4.8-3.2 8.6-7.5 10.2C7.7 20.1 4.5 16.3 4.5 11.5v-6z"/>'
                    '<path d="m8.6 12 2.4 2.4 4.4-4.8"/>',
    "shield-bug": '<path d="M12 2.5 19.5 5.5v6c0 4.8-3.2 8.6-7.5 10.2C7.7 20.1 4.5 16.3 4.5 11.5v-6z"/>'
                  '<ellipse cx="12" cy="12.5" rx="2.6" ry="3.4"/><path d="M12 9V7.6M9.4 11H8M16 11h-1.4'
                  'M9.4 14.2H8M16 14.2h-1.4"/>',
    "database": '<ellipse cx="12" cy="5.5" rx="7.5" ry="2.8"/><path d="M4.5 5.5v13c0 1.6 3.4 2.8 7.5 2.8'
                's7.5-1.2 7.5-2.8v-13"/><path d="M4.5 12c0 1.6 3.4 2.8 7.5 2.8s7.5-1.2 7.5-2.8"/>',
    "bell": '<path d="M6 9a6 6 0 0 1 12 0c0 6.5 2.8 8.5 2.8 8.5H3.2S6 15.5 6 9z"/><path d="M10 20.5a2.1 2.1 0 0 0 4 0"/>',
    "settings": '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v2.4M12 18.8v2.4M2.8 12h2.4M18.8 12h2.4'
                'M5.5 5.5l1.7 1.7M16.8 16.8l1.7 1.7M5.5 18.5l1.7-1.7M16.8 7.2l1.7-1.7"/>'
                '<circle cx="12" cy="12" r="6.6"/>',
    "alert": '<path d="M12 3.2 21.5 20H2.5z"/><path d="M12 9.5v5"/><circle cx="12" cy="17.2" r=".6" fill="COLOR"/>',
    "check-circle": '<circle cx="12" cy="12" r="9"/><path d="m8 12.2 2.8 2.8L16.2 9.4"/>',
    "x-circle": '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6M15 9l-6 6"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5"/><circle cx="12" cy="7.8" r=".6" fill="COLOR"/>',
    "search": '<circle cx="10.8" cy="10.8" r="6.8"/><path d="m20.5 20.5-4.9-4.9"/>',
    "upload": '<path d="M12 15.5V4M7 8.8 12 3.8l5 5"/><path d="M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15"/>',
    "trash": '<path d="M4 7h16M9.5 7V4.5h5V7M6.2 7l1 13h9.6l1-13M10 11v5.5M14 11v5.5"/>',
    "refresh": '<path d="M20 12a8 8 0 1 1-2.4-5.7"/><path d="M20 4v5.2h-5.2"/>',
    "lock": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8.2 10.5V7.5a3.8 3.8 0 0 1 7.6 0v3"/>',
    "unlock": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8.2 10.5V7.5a3.8 3.8 0 0 1 7.3-1.5"/>',
    "eye": '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    "copy": '<rect x="8.5" y="8.5" width="12" height="12" rx="2"/><path d="M15.5 8.5V5a1.5 1.5 0 0 0-1.5-1.5H5A1.5 1.5 0 0 0 3.5 5v9A1.5 1.5 0 0 0 5 15.5h3.5"/>',
    "external": '<path d="M14 3.5h6.5V10M20.5 3.5 11 13"/><path d="M18 14v5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 19V8a1.5 1.5 0 0 1 1.5-1.5h5"/>',
    "pause": '<path d="M8.5 5v14M15.5 5v14"/>',
    "play": '<path d="M7 4.5 19.5 12 7 19.5z"/>',
    "plug": '<path d="M9 2.5V7.5M15 2.5V7.5M6 7.5h12v3.5a6 6 0 0 1-12 0z"/><path d="M12 17v4.5"/>',
    "key": '<circle cx="7.5" cy="15.5" r="4.2"/><path d="M10.5 12.5 20 3M16.2 6.8l2.6 2.6M13.8 9.2l1.8 1.8"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 20.5a8 8 0 0 1 16 0"/>',
    "radar": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l5.6-5.6"/>'
             '<circle cx="12" cy="12" r=".8" fill="COLOR"/>',
    "chart": '<path d="M4 20V11M10 20V5M16 20v-8M21.5 20h-19"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5.2l3.4 2"/>',
    "wand": '<path d="m4 20 10.5-10.5M13 4.5l1 2 2 1-2 1-1 2-1-2-2-1 2-1zM19 11l.6 1.2 1.2.6-1.2.6L19 14.6l-.6-1.2-1.2-.6 1.2-.6z"/>',
    "biohazard": '<circle cx="12" cy="12" r="2"/><path d="M12 3.2a4.4 4.4 0 0 0-2.3 8.1M12 3.2a4.4 4.4 0 0 1 2.3 8.1'
                 'M4.4 16.6a4.4 4.4 0 0 0 7.6-1.4M4.4 16.6a4.4 4.4 0 0 1 3.9-5.9M19.6 16.6a4.4 4.4 0 0 1-7.6-1.4'
                 'M19.6 16.6a4.4 4.4 0 0 0-3.9-5.9"/>',
    "list": '<path d="M9 6h11.5M9 12h11.5M9 18h11.5"/><circle cx="4.5" cy="6" r=".9" fill="COLOR"/>'
            '<circle cx="4.5" cy="12" r=".9" fill="COLOR"/><circle cx="4.5" cy="18" r=".9" fill="COLOR"/>',
    "x": '<path d="m6 6 12 12M18 6 6 18"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "hat": '<path d="M2.5 18.5c3 1.4 16 1.4 19 0-1.6-.9-4-1.4-6.3-1.6L13 4.5c-.4-1.3-2.2-1.1-2.3.2'
           'L9.5 16.9c-2.6.2-5.3.7-7 1.6z"/><path d="M9.3 14.4h5.5"/>',
}


def _svg(name: str, color: str, stroke: float) -> bytes:
    body = PATHS[name].replace("COLOR", color)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
            f'stroke="{color}" stroke-width="{stroke}" stroke-linecap="round" '
            f'stroke-linejoin="round">{body}</svg>').encode()


@lru_cache(maxsize=512)
def pixmap(name: str, color: str = "#c99bff", size: int = 20, stroke: float = 1.8,
           dpr: float = 2.0) -> QPixmap:
    renderer = QSvgRenderer(QByteArray(_svg(name, color, stroke)))
    px = QPixmap(int(size * dpr), int(size * dpr))
    px.fill(Qt.GlobalColor.transparent)
    painter = QPainter(px)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter, QRectF(0, 0, size * dpr, size * dpr))
    painter.end()
    px.setDevicePixelRatio(dpr)
    return px


def icon(name: str, color: str = "#c99bff", size: int = 20) -> QIcon:
    ic = QIcon()
    ic.addPixmap(pixmap(name, color, size))
    return ic
