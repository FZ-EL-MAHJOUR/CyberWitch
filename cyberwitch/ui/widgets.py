"""Reusable widgets: cards, hero banners, stat tiles, verdict panels, charts, toggles..."""
from __future__ import annotations

import time
from datetime import datetime
from typing import Callable, Iterable

from PySide6.QtCore import (
    Property, QEasingCurve, QPoint, QPropertyAnimation, QRect, QRectF, QSize, Qt, Signal,
)
from PySide6.QtGui import (
    QBrush, QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap,
    QRadialGradient,
)
from PySide6.QtWidgets import (
    QAbstractButton, QFileDialog, QFrame, QGraphicsDropShadowEffect, QHBoxLayout, QLabel,
    QLayout, QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget, QWidgetItem,
)

from ..i18n import N_, _
from .. import config
from . import icons, theme


# --------------------------------------------------------------------------- helpers

def time_ago(ts: float | None) -> str:
    if not ts:
        return _("jamais")
    delta = max(0, time.time() - ts)
    if delta < 60:
        return _("à l'instant")
    if delta < 3600:
        return _("il y a {n} min", n=int(delta // 60))
    if delta < 86400:
        return _("il y a {n} h", n=int(delta // 3600))
    if delta < 7 * 86400:
        d = int(delta // 86400)
        return _("il y a {n} jours", n=d) if d > 1 else _("il y a 1 jour")
    return datetime.fromtimestamp(ts).strftime("%d/%m/%Y")


def fmt_datetime(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%d/%m/%Y %H:%M")


def fmt_size(n: int | None) -> str:
    if n is None:
        return "—"
    units = [_("o"), _("Ko"), _("Mo"), _("Go")]  # bytes / KB / MB / GB
    size = float(n)
    for i, unit in enumerate(units):
        if size < 1024 or i == len(units) - 1:
            return f"{size:.0f} {unit}" if i == 0 else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} {units[0]}"


def glow(widget: QWidget, color: str = theme.PURPLE, radius: int = 28, alpha: int = 90,
         offset: tuple[int, int] = (0, 0)) -> None:
    effect = QGraphicsDropShadowEffect(widget)
    effect.setBlurRadius(radius)
    effect.setColor(theme.qcolor(color, alpha))
    effect.setOffset(*offset)
    widget.setGraphicsEffect(effect)


def label(text: str = "", name: str | None = None, wrap: bool = False,
          selectable: bool = False) -> QLabel:
    lab = QLabel(text)
    if name:
        lab.setObjectName(name)
    lab.setWordWrap(wrap)
    if selectable:
        lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lab


def button(text: str, kind: str | None = None, icon_name: str | None = None,
           icon_color: str = "#ffffff", on_click: Callable | None = None) -> QPushButton:
    b = QPushButton(text)
    if kind:
        b.setObjectName(kind)
    if icon_name:
        b.setIcon(icons.icon(icon_name, icon_color, 18))
        b.setIconSize(QSize(17, 17))
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    if on_click:
        b.clicked.connect(on_click)
    return b


def icon_label(name: str, color: str, size: int = 20) -> QLabel:
    lab = QLabel()
    lab.setPixmap(icons.pixmap(name, color, size))
    lab.setFixedSize(size, size)
    return lab


def clear_layout(layout: QLayout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        w = item.widget()
        if w is not None:
            w.setParent(None)
            w.deleteLater()
        elif item.layout() is not None:
            clear_layout(item.layout())


def hline() -> QFrame:
    f = QFrame()
    f.setObjectName("Divider")
    return f


# --------------------------------------------------------------------------- layout

class FlowLayout(QLayout):
    """Wrapping horizontal layout (chips, tags)."""

    def __init__(self, parent=None, spacing: int = 8):
        super().__init__(parent)
        self._items: list = []
        self._spacing = spacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):
        self._items.append(item)

    def addWidget(self, w):  # noqa: N802 (Qt naming)
        self.addChildWidget(w)
        self.addItem(QWidgetItem(w))

    def count(self):
        return len(self._items)

    def itemAt(self, i):
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def expandingDirections(self):
        return Qt.Orientation(0)

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._do_layout(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._do_layout(rect, False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        size = QSize()
        for it in self._items:
            size = size.expandedTo(it.minimumSize())
        return size

    def _do_layout(self, rect, test):
        x, y, line_h = rect.x(), rect.y(), 0
        for it in self._items:
            hint = it.sizeHint()
            nx = x + hint.width() + self._spacing
            if nx - self._spacing > rect.right() and line_h > 0:
                x = rect.x()
                y += line_h + self._spacing
                nx = x + hint.width() + self._spacing
                line_h = 0
            if not test:
                it.setGeometry(QRect(QPoint(x, y), hint))
            x = nx
            line_h = max(line_h, hint.height())
        return y + line_h - rect.y()


# --------------------------------------------------------------------------- cards

class Card(QFrame):
    def __init__(self, parent=None, flat: bool = False, padding: int = 20, spacing: int = 12):
        super().__init__(parent)
        self.setObjectName("CardFlat" if flat else "Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(padding, padding, padding, padding)
        self.body.setSpacing(spacing)


class CardHeader(QWidget):
    def __init__(self, title: str, subtitle: str = "", icon_name: str | None = None,
                 icon_color: str = theme.PURPLE_LIGHT, right: QWidget | None = None):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        if icon_name:
            tile = IconTile(icon_name, icon_color, 38)
            lay.addWidget(tile, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        t = label(title, "H2")
        col.addWidget(t)
        if subtitle:
            col.addWidget(label(subtitle, "Muted", wrap=True))
        lay.addLayout(col, 1)
        if right:
            lay.addWidget(right, 0, Qt.AlignmentFlag.AlignVCenter)


class IconTile(QWidget):
    """Rounded tinted square holding an icon (stat cards, headers)."""

    def __init__(self, icon_name: str, color: str, size: int = 44):
        super().__init__()
        self.icon_name, self.color, self._size = icon_name, color, size
        self.setFixedSize(size, size)

    def set_icon(self, icon_name: str, color: str) -> None:
        self.icon_name, self.color = icon_name, color
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(0.5, 0.5, self.width() - 1, self.height() - 1)
        c = QColor(self.color)
        grad = QLinearGradient(r.topLeft(), r.bottomRight())
        grad.setColorAt(0, theme.qcolor(self.color, 70))
        grad.setColorAt(1, theme.qcolor(self.color, 22))
        p.setBrush(grad)
        p.setPen(QPen(theme.qcolor(self.color, 120), 1))
        p.drawRoundedRect(r, self._size * 0.28, self._size * 0.28)
        s = int(self._size * 0.52)
        px = icons.pixmap(self.icon_name, c.lighter(130).name(), s, 2.0)
        p.drawPixmap(int((self.width() - s) / 2), int((self.height() - s) / 2), px)


# --------------------------------------------------------------------------- hero

class HeroBanner(QFrame):
    """Page header: title + subtitle on the left, feature artwork blended on the right."""

    def __init__(self, title: str, subtitle: str, image: str, icon_name: str,
                 kicker: str = "", height: int = 210, accent: str = theme.PURPLE):
        super().__init__()
        self.setMinimumHeight(height)
        self.setMaximumHeight(height)
        self._src = QPixmap(config.image(image))
        self._scaled: QPixmap | None = None
        self._accent = accent
        lay = QHBoxLayout(self)
        lay.setContentsMargins(30, 24, 30, 24)
        lay.setSpacing(16)
        col = QVBoxLayout()
        col.setSpacing(6)
        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(IconTile(icon_name, accent, 46))
        if kicker:
            top.addWidget(label(kicker.upper(), "Kicker"))
        top.addStretch(1)
        col.addLayout(top)
        col.addSpacing(6)
        t = label(title, "H1")
        col.addWidget(t)
        sub = label(subtitle, "Subtitle", wrap=True)
        sub.setMaximumWidth(560)
        col.addWidget(sub)
        col.addStretch(1)
        self.extra = QHBoxLayout()
        self.extra.setSpacing(10)
        col.addLayout(self.extra)
        lay.addLayout(col, 1)
        lay.addStretch(1)

    def resizeEvent(self, e):
        self._scaled = None
        super().resizeEvent(e)

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        r = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        path = QPainterPath()
        path.addRoundedRect(r, 18, 18)
        p.setClipPath(path)
        bg = QLinearGradient(0, 0, self.width(), self.height())
        bg.setColorAt(0, QColor("#140a22"))
        bg.setColorAt(1, QColor("#0c0614"))
        p.fillPath(path, bg)
        glow_g = QRadialGradient(self.width() * 0.12, self.height() * 0.1, self.width() * 0.5)
        glow_g.setColorAt(0, theme.qcolor(self._accent, 45))
        glow_g.setColorAt(1, theme.qcolor(self._accent, 0))
        p.fillPath(path, glow_g)
        if not self._src.isNull():
            if self._scaled is None or self._scaled.height() != self.height():
                self._scaled = self._src.scaledToHeight(
                    int(self.height() * 1.02), Qt.TransformationMode.SmoothTransformation)
            img = self._scaled
            x = self.width() - img.width()
            p.drawPixmap(int(x), int((self.height() - img.height()) / 2), img)
            fade = QLinearGradient(x, 0, x + img.width() * 0.35, 0)
            fade.setColorAt(0, QColor(12, 6, 20, 255))
            fade.setColorAt(1, QColor(12, 6, 20, 0))
            p.fillRect(QRectF(x - 1, 0, img.width() * 0.35, self.height()), fade)
        p.setClipping(False)
        p.setPen(QPen(theme.qcolor(theme.PURPLE, 90), 1))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(r, 18, 18)


# --------------------------------------------------------------------------- stats

class StatCard(QFrame):
    def __init__(self, icon_name: str, color: str, caption: str):
        super().__init__()
        self.setObjectName("Card")
        self.setMinimumHeight(96)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(14)
        self.tile = IconTile(icon_name, color, 50)
        lay.addWidget(self.tile)
        col = QVBoxLayout()
        col.setSpacing(0)
        self.value = QLabel("0")
        self.value.setFont(theme.sans(21, QFont.Weight.Bold))
        col.addWidget(self.value)
        self.caption = label(caption, "Muted")
        col.addWidget(self.caption)
        self.sub = label("", "Dim")
        col.addWidget(self.sub)
        self.sub.hide()
        lay.addLayout(col, 1)

    def set(self, value: int | str, sub: str = "") -> None:
        self.value.setText(str(value))
        self.sub.setText(sub)
        self.sub.setVisible(bool(sub))


class Pill(QLabel):
    def __init__(self, text: str = "", level: str = "info"):
        super().__init__(text)
        self.set_level(level, text)

    def set_level(self, level: str, text: str | None = None) -> None:
        if text is not None:
            self.setText(text)
        c = theme.level_color(level)
        self.setStyleSheet(
            f"QLabel {{ color: {c}; background: {theme.qcolor(c, 38).name(QColor.NameFormat.HexArgb)};"
            f" border: 1px solid {theme.qcolor(c, 120).name(QColor.NameFormat.HexArgb)};"
            " border-radius: 10px; padding: 2px 10px; font-weight: 700; font-size: 8.5pt; }")
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)


class StatusDot(QWidget):
    def __init__(self, color: str = theme.SAFE, size: int = 10):
        super().__init__()
        self.color = color
        self.setFixedSize(size + 6, size + 6)

    def set_color(self, color: str) -> None:
        self.color = color
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        c = QColor(self.color)
        g = QRadialGradient(self.width() / 2, self.height() / 2, self.width() / 2)
        g.setColorAt(0, theme.qcolor(self.color, 150))
        g.setColorAt(1, theme.qcolor(self.color, 0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(g)
        p.drawEllipse(self.rect())
        p.setBrush(c)
        m = 3
        p.drawEllipse(QRectF(m, m, self.width() - 2 * m, self.height() - 2 * m))


# --------------------------------------------------------------------------- verdict

VERDICT_STYLE = {
    "dangerous": (theme.DANGER, "alert", N_("Danger !")),
    "suspicious": (theme.WARNING, "alert", N_("Avertissement !")),
    "clean": (theme.SAFE, "check-circle", N_("Aucune menace détectée")),
    "unknown": (theme.TEXT_DIM, "info", N_("Analyse impossible")),
}
SEVERITY_COLORS = {
    "critical": theme.DANGER, "high": "#ff6b4a", "medium": theme.WARNING,
    "low": "#d6b25e", "info": theme.INFO,
}
SEVERITY_LABELS = {
    "critical": N_("Critique"), "high": N_("Élevé"), "medium": N_("Moyen"), "low": N_("Faible"), "info": "Info",
}
SOURCE_STATUS = {
    "ok": ("check-circle", theme.SAFE), "hit": ("alert", theme.DANGER),
    "skipped": ("info", theme.TEXT_DIM), "error": ("x-circle", theme.WARNING),
}


class ScoreBar(QWidget):
    def __init__(self):
        super().__init__()
        self.value = 0
        self.color = theme.SAFE
        self.setFixedHeight(8)

    def set(self, value: int, color: str) -> None:
        self.value, self.color = max(0, min(100, value)), color
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect())
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(255, 255, 255, 18))
        p.drawRoundedRect(r, 4, 4)
        w = r.width() * self.value / 100
        if w > 0:
            g = QLinearGradient(0, 0, r.width(), 0)
            g.setColorAt(0, theme.qcolor(self.color, 160))
            g.setColorAt(1, QColor(self.color))
            p.setBrush(g)
            p.drawRoundedRect(QRectF(0, 0, max(w, 8), r.height()), 4, 4)


class FindingRow(QFrame):
    def __init__(self, finding: dict):
        super().__init__()
        sev = finding.get("severity", "info")
        color = SEVERITY_COLORS.get(sev, theme.INFO)
        self.setStyleSheet(
            "FindingRow { background: rgba(255,255,255,0.025); border: 1px solid "
            f"{theme.BORDER_SOFT}; border-left: 3px solid {color}; border-radius: 9px; }}")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(12)
        col = QVBoxLayout()
        col.setSpacing(3)
        head = QHBoxLayout()
        head.setSpacing(8)
        t = label(finding.get("title", ""), "H3", wrap=True)
        head.addWidget(t, 1)
        pill = Pill(_(SEVERITY_LABELS[sev]) if sev in SEVERITY_LABELS else sev, "info")
        pill.setStyleSheet(
            f"QLabel {{ color: {color}; border: 1px solid {color}; border-radius: 9px;"
            " padding: 1px 8px; font-size: 8pt; font-weight: 700; }")
        head.addWidget(pill, 0, Qt.AlignmentFlag.AlignTop)
        col.addLayout(head)
        if finding.get("detail"):
            d = label(finding["detail"], "Muted", wrap=True, selectable=True)
            col.addWidget(d)
        lay.addLayout(col, 1)


class SourceChip(QLabel):
    def __init__(self, source: dict):
        status = source.get("status", "ok")
        icon_name, color = SOURCE_STATUS.get(status, ("info", theme.TEXT_DIM))
        text = source.get("name", "")
        super().__init__(text)
        detail = source.get("detail") or ""
        self.setToolTip(f"{text} — {detail}" if detail else text)
        self.setStyleSheet(
            f"QLabel {{ color: {theme.TEXT_MUTED}; background: rgba(255,255,255,0.03);"
            f" border: 1px solid {theme.qcolor(color, 110).name(QColor.NameFormat.HexArgb)};"
            " border-radius: 11px; padding: 3px 10px 3px 27px; font-size: 8.5pt; }")
        self._icon = icons.pixmap(icon_name, color, 13)

    def sizeHint(self):
        s = super().sizeHint()
        return QSize(s.width(), max(s.height(), 24))

    def paintEvent(self, e):
        super().paintEvent(e)
        p = QPainter(self)
        p.drawPixmap(10, int((self.height() - 13) / 2), self._icon)


class VerdictPanel(QWidget):
    """Displays a ScanResult dict: headline alert, score, findings and sources."""

    def __init__(self):
        super().__init__()
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(0, 0, 0, 0)
        self.lay.setSpacing(12)
        self.alert = QFrame()
        self.alert.setObjectName("Alert")
        al = QHBoxLayout(self.alert)
        al.setContentsMargins(18, 16, 18, 16)
        al.setSpacing(16)
        self.alert_icon = IconTile("alert", theme.DANGER, 54)
        al.addWidget(self.alert_icon, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(4)
        self.headline = QLabel()
        self.headline.setFont(theme.serif(17))
        col.addWidget(self.headline)
        self.message = label("", "Muted", wrap=True)
        col.addWidget(self.message)
        score_row = QHBoxLayout()
        score_row.setSpacing(10)
        self.score_label = label("", "Dim")
        self.score = ScoreBar()
        score_row.addWidget(label(_("Niveau de risque"), "Dim"))
        score_row.addWidget(self.score, 1)
        score_row.addWidget(self.score_label)
        col.addSpacing(4)
        col.addLayout(score_row)
        self.target = label("", "Dim", wrap=True, selectable=True)
        col.addWidget(self.target)
        al.addLayout(col, 1)
        self.actions = QVBoxLayout()
        self.actions.setSpacing(8)
        al.addLayout(self.actions)
        self.lay.addWidget(self.alert)

        self.findings_box = QVBoxLayout()
        self.findings_box.setSpacing(8)
        self.lay.addLayout(self.findings_box)

        self.sources_title = label(_("Vérifications effectuées"), "Dim")
        self.lay.addWidget(self.sources_title)
        self.sources_host = QWidget()
        self.sources = FlowLayout(self.sources_host, spacing=6)
        self.lay.addWidget(self.sources_host)
        self.hide()

    def clear_actions(self) -> None:
        clear_layout(self.actions)

    def add_action(self, btn: QPushButton) -> None:
        self.actions.addWidget(btn)

    def show_result(self, data: dict, message: str | None = None, target: str | None = None,
                    headline: str | None = None) -> None:
        verdict = data.get("verdict", "unknown")
        color, icon_name, default_head = VERDICT_STYLE.get(verdict, VERDICT_STYLE["unknown"])
        self.alert.setStyleSheet(
            f"QFrame#Alert {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:1,"
            f" stop:0 {theme.qcolor(color, 48).name(QColor.NameFormat.HexArgb)},"
            f" stop:1 rgba(20,10,32,0.92)); border: 1px solid {color}; border-radius: 14px; }}")
        glow(self.alert, color, 36, 110)
        self.alert_icon.set_icon(icon_name, color)
        self.headline.setText(headline or _(default_head))
        self.headline.setStyleSheet(f"color: {color};")
        self.message.setText(message or "")
        self.message.setVisible(bool(message))
        score = int(data.get("score", 0))
        self.score.set(score, color)
        self.score_label.setText(f"{score}/100")
        self.target.setText(target or "")
        self.target.setVisible(bool(target))

        clear_layout(self.findings_box)
        findings = data.get("findings", [])
        shown = [f for f in findings if f.get("severity") != "info"]
        infos = [f for f in findings if f.get("severity") == "info"]
        if shown:
            self.findings_box.addWidget(label(_("Indicateurs relevés ({n})", n=len(shown)), "H3"))
        for f in shown + infos:
            self.findings_box.addWidget(FindingRow(f))

        clear_layout(self.sources)
        for s in data.get("sources", []):
            self.sources.addWidget(SourceChip(s))
        has_sources = bool(data.get("sources"))
        self.sources_title.setVisible(has_sources)
        self.sources_host.setVisible(has_sources)
        self.show()


# --------------------------------------------------------------------------- notifications

NOTIF_ICON = {
    "danger": ("alert", theme.DANGER), "warning": ("alert", theme.WARNING),
    "protected": ("check-circle", theme.SAFE), "info": ("info", theme.INFO),
}


class NotificationRow(QFrame):
    def __init__(self, n: dict, compact: bool = False):
        super().__init__()
        level = n.get("level", "info")
        icon_name, color = NOTIF_ICON.get(level, NOTIF_ICON["info"])
        unread = not n.get("is_read", 1)
        bg = "rgba(168,85,247,0.07)" if unread else "rgba(255,255,255,0.02)"
        self.setStyleSheet(
            f"NotificationRow {{ background: {bg}; border: 1px solid {theme.BORDER_SOFT};"
            " border-radius: 10px; }")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 9 if compact else 12, 12, 9 if compact else 12)
        lay.setSpacing(12)
        lay.addWidget(IconTile(icon_name, color, 30 if compact else 38), 0,
                      Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        title = label(n.get("title", ""), "H3", wrap=True)
        col.addWidget(title)
        if not compact:
            col.addWidget(label(n.get("message", ""), "Muted", wrap=True))
        lay.addLayout(col, 1)
        right = QVBoxLayout()
        right.setSpacing(4)
        right.addWidget(label(time_ago(n.get("created_at")), "Dim"), 0,
                        Qt.AlignmentFlag.AlignRight)
        if not compact and level in theme.LEVEL_LABELS:
            right.addWidget(Pill(theme.LEVEL_LABELS[level], level), 0, Qt.AlignmentFlag.AlignRight)
        right.addStretch(1)
        lay.addLayout(right)
        if compact:
            self.setToolTip(n.get("message", ""))


class EmptyState(QWidget):
    def __init__(self, icon_name: str, title: str, text: str = ""):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 22, 10, 22)
        lay.setSpacing(6)
        ic = icon_label(icon_name, theme.TEXT_DIM, 30)
        lay.addWidget(ic, 0, Qt.AlignmentFlag.AlignHCenter)
        t = label(title, "H3")
        t.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        lay.addWidget(t)
        if text:
            d = label(text, "Dim", wrap=True)
            d.setAlignment(Qt.AlignmentFlag.AlignHCenter)
            lay.addWidget(d)


# --------------------------------------------------------------------------- chart

class ActivityChart(QWidget):
    """Seven-day bar chart: analyses (violet) and threats (orange)."""

    def __init__(self):
        super().__init__()
        self.data: list[dict] = []
        self.setMinimumHeight(170)

    def set_data(self, data: list[dict]) -> None:
        self.data = data
        self.update()

    def paintEvent(self, _event):
        if not self.data:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        left, bottom, top = 28, 26, 12
        plot_h = h - bottom - top
        peak = max(1, max(max(d["analysed"], d["threats"]) for d in self.data))
        nice = max(4, peak)
        p.setFont(theme.sans(8))
        for i in range(0, 5):
            y = top + plot_h - plot_h * i / 4
            p.setPen(QPen(QColor(255, 255, 255, 14), 1))
            p.drawLine(int(left), int(y), w, int(y))
            p.setPen(QColor(theme.TEXT_DIM))
            val = round(nice * i / 4)
            p.drawText(QRectF(0, y - 8, left - 6, 16),
                       Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(val))
        n = len(self.data)
        slot = (w - left) / n
        bw = min(16.0, slot * 0.26)
        days = [_("lun"), _("mar"), _("mer"), _("jeu"), _("ven"), _("sam"), _("dim")]
        for i, d in enumerate(self.data):
            cx = left + slot * i + slot / 2
            for j, (key, color) in enumerate((("analysed", theme.PURPLE), ("threats", theme.ORANGE))):
                v = d[key]
                bh = plot_h * v / nice
                x = cx - bw - 2 + j * (bw + 4)
                r = QRectF(x, top + plot_h - bh, bw, max(bh, 0))
                if v > 0:
                    g = QLinearGradient(r.topLeft(), r.bottomLeft())
                    g.setColorAt(0, QColor(color))
                    g.setColorAt(1, theme.qcolor(color, 60))
                    p.setPen(Qt.PenStyle.NoPen)
                    p.setBrush(g)
                    p.drawRoundedRect(r, 3, 3)
            p.setPen(QColor(theme.TEXT_DIM))
            day = d["day"]
            text = _("auj.") if i == n - 1 else days[day.weekday()]
            p.drawText(QRectF(cx - 30, h - bottom + 6, 60, 16), Qt.AlignmentFlag.AlignHCenter, text)


# --------------------------------------------------------------------------- inputs

class ToggleSwitch(QAbstractButton):
    """Animated on/off switch."""

    def __init__(self, checked: bool = False):
        super().__init__()
        self.setCheckable(True)
        self.setChecked(checked)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(46, 26)
        self._pos = 1.0 if checked else 0.0
        self._anim = QPropertyAnimation(self, b"pos", self)
        self._anim.setDuration(160)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.toggled.connect(self._animate)

    def _animate(self, on: bool) -> None:
        self._anim.stop()
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(1.0 if on else 0.0)
        self._anim.start()

    def get_pos(self) -> float:
        return self._pos

    def set_pos(self, v: float) -> None:
        self._pos = v
        self.update()

    pos = Property(float, get_pos, set_pos)

    def setChecked(self, on: bool) -> None:  # noqa: N802 keep in sync without animation
        super().setChecked(on)
        self._pos = 1.0 if on else 0.0
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(1, 1, self.width() - 2, self.height() - 2)
        off, on = QColor(60, 40, 90), QColor(theme.PURPLE)
        c = QColor(
            int(off.red() + (on.red() - off.red()) * self._pos),
            int(off.green() + (on.green() - off.green()) * self._pos),
            int(off.blue() + (on.blue() - off.blue()) * self._pos))
        if not self.isEnabled():
            c.setAlpha(90)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(c)
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        d = r.height() - 6
        x = r.left() + 3 + (r.width() - d - 6) * self._pos
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QRectF(x, r.top() + 3, d, d))


class DropZone(QFrame):
    """Drag & drop area that also opens a file dialog on click."""

    file_chosen = Signal(str)

    def __init__(self, title: str, subtitle: str, filters: str = N_("Tous les fichiers (*)")):
        super().__init__()
        self.filters = filters
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(150)
        self._hover = False
        lay = QVBoxLayout(self)
        lay.setSpacing(6)
        lay.setContentsMargins(20, 22, 20, 22)
        lay.addStretch(1)
        lay.addWidget(IconTile("upload", theme.PURPLE, 48), 0, Qt.AlignmentFlag.AlignHCenter)
        t = label(title, "H3")
        t.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        lay.addWidget(t)
        s = label(subtitle, "Dim", wrap=True)
        s.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        lay.addWidget(s)
        lay.addStretch(1)

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        p.setBrush(theme.qcolor(theme.PURPLE, 34 if self._hover else 14))
        pen = QPen(theme.qcolor(theme.PURPLE_LIGHT, 200 if self._hover else 110), 1.4)
        pen.setStyle(Qt.PenStyle.DashLine)
        pen.setDashPattern([5, 4])
        p.setPen(pen)
        p.drawRoundedRect(r, 14, 14)

    def enterEvent(self, e):
        self._hover = True
        self.update()

    def leaveEvent(self, e):
        self._hover = False
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            path, _filter = QFileDialog.getOpenFileName(self, _("Choisir un fichier"), "",
                                                         _(self.filters))
            if path:
                self.file_chosen.emit(path)

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
            self._hover = True
            self.update()

    def dragLeaveEvent(self, e):
        self._hover = False
        self.update()

    def dropEvent(self, e):
        self._hover = False
        self.update()
        for url in e.mimeData().urls():
            if url.isLocalFile():
                self.file_chosen.emit(url.toLocalFile())
                break


# --------------------------------------------------------------------------- page

class Page(QScrollArea):
    """Scrollable page with a vertical content layout."""

    def __init__(self):
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        body.setObjectName("PageBody")
        self.content = QVBoxLayout(body)
        self.content.setContentsMargins(28, 24, 28, 32)
        self.content.setSpacing(18)
        self.setWidget(body)
        self.viewport().setObjectName("PageViewport")  # styled transparent in theme.py

    def on_show(self) -> None:
        """Called by the main window when the page becomes visible."""


def row(*widgets: QWidget, spacing: int = 16, stretch: Iterable[int] | None = None) -> QHBoxLayout:
    lay = QHBoxLayout()
    lay.setSpacing(spacing)
    stretch = list(stretch or [1] * len(widgets))
    for w, s in zip(widgets, stretch):
        lay.addWidget(w, s)
    return lay
