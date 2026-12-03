"""Visual identity: colours, fonts and the global Qt stylesheet.

Palette taken from the CyberWitch design board: deep black, midnight purple,
violet glow and pumpkin orange, with semantic red / amber / green for alerts.
"""
from __future__ import annotations

from PySide6.QtGui import QColor, QFont, QFontDatabase

BG = "#0a0510"
SURFACE = "#150b22"
SURFACE_2 = "#1c0f2e"
SURFACE_3 = "#251439"
BORDER = "#3b2163"
BORDER_SOFT = "#2a1746"
PURPLE = "#a855f7"
PURPLE_LIGHT = "#c99bff"
PURPLE_DEEP = "#6d28d9"
ORANGE = "#f97316"
ORANGE_LIGHT = "#fdba74"
TEXT = "#f4ecff"
TEXT_MUTED = "#bfaedb"
TEXT_DIM = "#8b78aa"
DANGER = "#f0453a"
WARNING = "#f59e0b"
SAFE = "#2fd36b"
INFO = "#a78bfa"

LEVEL_COLORS = {
    "danger": DANGER, "dangerous": DANGER,
    "warning": WARNING, "suspicious": WARNING,
    "protected": SAFE, "clean": SAFE, "active": SAFE,
    "info": INFO, "unknown": TEXT_DIM, "paused": TEXT_DIM, "partial": WARNING,
}
LEVEL_LABELS = {
    "danger": "Danger", "warning": "Warning", "protected": "Protected", "info": "Info",
}

SERIF_CANDIDATES = ["Constantia", "Palatino Linotype", "Georgia", "Cambria", "Times New Roman"]
SANS_CANDIDATES = ["Segoe UI", "Segoe UI Variable Text", "Arial"]

_serif = None
_sans = None


def serif_family() -> str:
    global _serif
    if _serif is None:
        families = set(QFontDatabase.families())
        _serif = next((f for f in SERIF_CANDIDATES if f in families), "serif")
    return _serif


def sans_family() -> str:
    global _sans
    if _sans is None:
        families = set(QFontDatabase.families())
        _sans = next((f for f in SANS_CANDIDATES if f in families), "sans-serif")
    return _sans


def serif(size: float, bold: bool = True) -> QFont:
    f = QFont(serif_family())
    f.setPointSizeF(size)
    f.setBold(bold)
    return f


def sans(size: float, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    f = QFont(sans_family())
    f.setPointSizeF(size)
    f.setWeight(weight)
    return f


def qcolor(hex_color: str, alpha: int = 255) -> QColor:
    c = QColor(hex_color)
    c.setAlpha(alpha)
    return c


def level_color(level: str) -> str:
    return LEVEL_COLORS.get(level, INFO)


def stylesheet() -> str:
    s = serif_family()
    return f"""
* {{
    color: {TEXT};
    outline: none;
}}
QMainWindow, QDialog {{ background: {BG}; }}
QToolTip {{
    background: {SURFACE_2}; color: {TEXT}; border: 1px solid {BORDER};
    padding: 6px 8px; border-radius: 6px;
}}
QLabel {{ background: transparent; }}
QLabel#H1 {{ font-family: "{s}"; font-size: 22pt; font-weight: 700; color: {TEXT}; }}
QLabel#H2 {{ font-family: "{s}"; font-size: 14.5pt; font-weight: 700; color: {TEXT}; }}
QLabel#H3 {{ font-size: 11pt; font-weight: 600; color: {TEXT}; }}
QLabel#Subtitle {{ color: {TEXT_MUTED}; font-size: 10.5pt; }}
QLabel#Muted {{ color: {TEXT_MUTED}; }}
QLabel#Dim {{ color: {TEXT_DIM}; font-size: 9pt; }}
QLabel#Kicker {{ color: {ORANGE_LIGHT}; font-size: 8.5pt; font-weight: 700; letter-spacing: 1.5px; }}
QLabel#Link {{ color: {PURPLE_LIGHT}; }}

QFrame#Card {{
    background: rgba(21, 11, 34, 0.86);
    border: 1px solid {BORDER_SOFT};
    border-radius: 14px;
}}
QFrame#CardFlat {{
    background: rgba(28, 15, 46, 0.7);
    border: 1px solid {BORDER_SOFT};
    border-radius: 12px;
}}
QFrame#Divider {{ background: {BORDER_SOFT}; max-height: 1px; min-height: 1px; border: none; }}

QScrollArea, QScrollArea > QWidget > QWidget#PageBody {{ background: transparent; border: none; }}
QWidget#PageBody, QWidget#PageViewport {{ background: transparent; }}

QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox {{
    background: rgba(9, 4, 16, 0.92);
    border: 1px solid {BORDER};
    border-radius: 10px;
    padding: 9px 12px;
    selection-background-color: {PURPLE_DEEP};
    color: {TEXT};
}}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus {{
    border: 1px solid {PURPLE};
}}
QLineEdit:disabled {{ color: {TEXT_DIM}; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox QAbstractItemView {{
    background: {SURFACE_2}; border: 1px solid {BORDER}; selection-background-color: {PURPLE_DEEP};
}}
QSpinBox::up-button, QSpinBox::down-button {{ width: 0; border: none; }}

QPushButton {{
    background: rgba(168, 85, 247, 0.10);
    border: 1px solid {BORDER};
    border-radius: 10px;
    padding: 9px 16px;
    font-weight: 600;
    color: {TEXT};
}}
QPushButton:hover {{ background: rgba(168, 85, 247, 0.20); border-color: {PURPLE}; }}
QPushButton:pressed {{ background: rgba(168, 85, 247, 0.30); }}
QPushButton:disabled {{ color: {TEXT_DIM}; border-color: {BORDER_SOFT}; background: rgba(255,255,255,0.03); }}
QPushButton#Primary {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #7c3aed, stop:1 #b14dff);
    border: 1px solid #c084fc; color: white;
}}
QPushButton#Primary:hover {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #8b4cf6, stop:1 #c26bff);
}}
QPushButton#Primary:disabled {{ background: #3a2560; border-color: #4b3275; color: #b9a7d6; }}
QPushButton#Orange {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #ea580c, stop:1 #fb923c);
    border: 1px solid #fdba74; color: #1a0a00;
}}
QPushButton#Orange:hover {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #f97316, stop:1 #fdba74);
}}
QPushButton#Danger {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #b91c1c, stop:1 #ef4444);
    border: 1px solid #fca5a5; color: white;
}}
QPushButton#Danger:hover {{ background: #ef4444; }}
QPushButton#Safe {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #15803d, stop:1 #22c55e);
    border: 1px solid #86efac; color: #04140a;
}}
QPushButton#Ghost {{ background: transparent; border: 1px solid {BORDER_SOFT}; color: {TEXT_MUTED}; }}
QPushButton#Ghost:hover {{ color: {TEXT}; border-color: {PURPLE}; }}
QPushButton#LinkButton {{
    background: transparent; border: none; color: {PURPLE_LIGHT}; padding: 2px 4px; font-weight: 600;
}}
QPushButton#LinkButton:hover {{ color: white; }}
QPushButton#Nav {{
    text-align: left; padding: 11px 14px; border-radius: 11px; font-weight: 600;
    color: {TEXT_MUTED}; background: transparent; border: 1px solid transparent; font-size: 10.5pt;
}}
QPushButton#Nav:hover {{ color: {TEXT}; background: rgba(168, 85, 247, 0.08); }}
QPushButton#Nav:checked {{
    color: white;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 rgba(168,85,247,0.30), stop:1 rgba(168,85,247,0.06));
    border: 1px solid rgba(192, 132, 252, 0.45);
}}
QPushButton#Segment {{
    background: transparent; border: 1px solid {BORDER_SOFT}; border-radius: 14px;
    padding: 5px 16px; min-height: 18px; color: {TEXT_MUTED};
}}
QPushButton#Segment:checked {{ background: rgba(168,85,247,0.22); border-color: {PURPLE}; color: white; }}

QTableWidget {{
    background: transparent; border: none; gridline-color: transparent;
    selection-background-color: rgba(168,85,247,0.18); selection-color: {TEXT};
    alternate-background-color: rgba(255,255,255,0.015);
}}
QTableWidget::item {{ padding: 6px 8px; border-bottom: 1px solid {BORDER_SOFT}; }}
QHeaderView::section {{
    background: transparent; color: {TEXT_DIM}; border: none; border-bottom: 1px solid {BORDER};
    padding: 8px; font-weight: 700; font-size: 8.5pt; text-transform: uppercase;
}}
QTableCornerButton::section {{ background: transparent; border: none; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 4px 2px; }}
QScrollBar::handle:vertical {{ background: #3d2566; border-radius: 3px; min-height: 40px; }}
QScrollBar::handle:vertical:hover {{ background: {PURPLE_DEEP}; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px 4px; }}
QScrollBar::handle:horizontal {{ background: #3d2566; border-radius: 3px; min-width: 40px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QProgressBar {{
    background: rgba(255,255,255,0.05); border: 1px solid {BORDER_SOFT}; border-radius: 6px;
    height: 10px; text-align: center; color: transparent;
}}
QProgressBar::chunk {{
    border-radius: 5px;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #7c3aed, stop:1 {ORANGE});
}}

QCheckBox {{ spacing: 10px; color: {TEXT}; }}
QCheckBox::indicator {{
    width: 18px; height: 18px; border-radius: 5px; border: 1px solid {BORDER}; background: rgba(9,4,16,0.9);
}}
QCheckBox::indicator:checked {{ background: {PURPLE}; border-color: {PURPLE_LIGHT}; }}

QMessageBox {{ background: {SURFACE}; }}
QMessageBox QLabel {{ color: {TEXT}; font-size: 10.5pt; }}
QMenu {{
    background: {SURFACE_2}; border: 1px solid {BORDER}; padding: 6px; border-radius: 10px;
}}
QMenu::item {{ padding: 8px 22px 8px 14px; border-radius: 6px; }}
QMenu::item:selected {{ background: rgba(168,85,247,0.25); }}
QMenu::separator {{ height: 1px; background: {BORDER_SOFT}; margin: 5px 8px; }}
"""
