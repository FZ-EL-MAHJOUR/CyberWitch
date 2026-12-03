"""Halloween alert pop-ups.

Frameless, always-on-top cards that slide in at the bottom-right of the screen
even when the main window is closed (CyberWitch keeps running in the tray).
Each card shows the pumpkin guardian, a Halloween title, the risk level badge
(Danger / Warning / Protected), the explanation and contextual actions.
"""
from __future__ import annotations

import os
import sys
from typing import Callable

from PySide6.QtCore import (
    QEasingCurve, QParallelAnimationGroup, QPoint, QPropertyAnimation, QRectF, Qt, QTimer,
)
from PySide6.QtGui import QColor, QGuiApplication, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from shiboken6 import isValid

from .. import config
from . import icons, theme
from .widgets import Pill

WIDTH = 400
MARGIN = 18
MAX_VISIBLE = 4

LEVEL_BADGE = {"danger": "Danger", "warning": "Warning", "protected": "Protected", "info": "Info"}


# Each severity has its own pumpkin cut from the artwork supplied for Kiroween.
LEVEL_IMAGE = {
    "protected": "pumpkin_safe.png",
    "clean": "pumpkin_safe.png",
    "active": "pumpkin_safe.png",
    "danger": "pumpkin_danger.png",
    "dangerous": "pumpkin_danger.png",
    "warning": "pumpkin_warning.png",
    "suspicious": "pumpkin_warning.png",
}
LEVEL_SOUND = {
    "protected": "safe.wav",
    "clean": "safe.wav",
    "active": "safe.wav",
    "danger": "danger.wav",
    "dangerous": "danger.wav",
    "warning": "warning.wav",
    "suspicious": "warning.wav",
}


def play_alert_sound(level: str = "info") -> None:
    """Play the matching bundled Kiroween sound without blocking the UI."""
    sound_name = LEVEL_SOUND.get(level, "safe.wav")
    sound_path = config.sound(sound_name)
    if sys.platform == "win32":
        try:
            import winsound

            # Replace a currently playing alert instead of stacking sounds.
            winsound.PlaySound(None, winsound.SND_PURGE)
            winsound.PlaySound(
                sound_path,
                winsound.SND_FILENAME | winsound.SND_ASYNC | winsound.SND_NODEFAULT,
            )
            return
        except (RuntimeError, OSError):
            pass
    QApplication.beep()


class Toast(QWidget):
    def __init__(self, manager: "Notifier", payload: dict, actions: list[tuple[str, str, Callable]],
                 seconds: int):
        super().__init__(None, Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint
                         | Qt.WindowType.WindowStaysOnTopHint)
        self.manager = manager
        self.level = payload.get("level", "info")
        self.color = theme.level_color(self.level)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setFixedWidth(WIDTH)
        self.setMinimumHeight(122)
        pumpkin_name = LEVEL_IMAGE.get(self.level, "pumpkin.png")
        pumpkin_path = config.image(pumpkin_name)
        if not os.path.exists(pumpkin_path):
            pumpkin_path = config.image("pumpkin.png")
        self._pumpkin = QPixmap(pumpkin_path).scaled(
            88, 88, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
        self._remaining = 1.0
        self._total_ms = seconds * 1000
        self._elapsed = 0
        self._hovered = False
        self._dismissed = False
        self.destroyed.connect(lambda *_: manager.forget(self))

        outer = QHBoxLayout(self)
        outer.setContentsMargins(116, 16, 16, 16)  # room for the 88 px pumpkin
        outer.setSpacing(0)
        col = QVBoxLayout()
        col.setSpacing(6)
        top = QHBoxLayout()
        top.setSpacing(8)
        top.addWidget(Pill(LEVEL_BADGE.get(self.level, "Info"), self.level))
        brand = QLabel("CyberWitch")
        brand.setStyleSheet(f"color: {theme.TEXT_DIM}; font-size: 8.5pt;")
        top.addWidget(brand)
        top.addStretch(1)
        close = QPushButton()
        close.setIcon(icons.icon("x", theme.TEXT_MUTED, 14))
        close.setFixedSize(24, 24)
        close.setCursor(Qt.CursorShape.PointingHandCursor)
        close.setStyleSheet("QPushButton { background: transparent; border: none; padding: 0; }"
                            "QPushButton:hover { background: rgba(255,255,255,0.08); border-radius: 12px; }")
        close.clicked.connect(self.dismiss)
        top.addWidget(close)
        col.addLayout(top)

        title = QLabel(payload.get("title", ""))
        title.setWordWrap(True)
        title.setFont(theme.serif(13.5))
        title.setStyleSheet(f"color: {self.color};")
        col.addWidget(title)
        msg = QLabel(payload.get("message", ""))
        msg.setWordWrap(True)
        msg.setStyleSheet(f"color: {theme.TEXT}; font-size: 9.5pt;")
        col.addWidget(msg)
        if actions:
            row = QHBoxLayout()
            row.setSpacing(8)
            for text, kind, cb in actions:
                b = QPushButton(text)
                b.setObjectName(kind)
                b.setCursor(Qt.CursorShape.PointingHandCursor)
                b.setStyleSheet("padding: 6px 12px; font-size: 9pt;")
                b.clicked.connect(lambda _=False, c=cb: self._run(c))
                row.addWidget(b)
            row.addStretch(1)
            col.addSpacing(4)
            col.addLayout(row)
        outer.addLayout(col, 1)

        self._tick = QTimer(self)
        self._tick.setInterval(50)
        self._tick.timeout.connect(self._advance)
        self.adjustSize()

    # ----------------------------------------------------------------- life
    def start(self) -> None:
        self._tick.start()

    def _advance(self) -> None:
        if self._hovered:
            return
        self._elapsed += 50
        self._remaining = max(0.0, 1 - self._elapsed / self._total_ms)
        self.update()
        if self._elapsed >= self._total_ms:
            self.dismiss()

    def _run(self, cb: Callable) -> None:
        try:
            cb()
        finally:
            self.dismiss()

    def dismiss(self) -> None:
        if self._dismissed:
            return
        self._dismissed = True
        self._tick.stop()
        self.manager.remove(self)
        anim = QPropertyAnimation(self, b"windowOpacity", self)
        anim.setDuration(220)
        anim.setStartValue(self.windowOpacity())
        anim.setEndValue(0.0)
        anim.finished.connect(self.close)
        anim.start()

    def enterEvent(self, e):
        self._hovered = True

    def leaveEvent(self, e):
        self._hovered = False

    # ---------------------------------------------------------------- paint
    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        r = QRectF(self.rect()).adjusted(6, 6, -6, -6)
        # outer glow
        for i, a in ((6, 18), (4, 30), (2, 50)):
            p.setPen(QPen(theme.qcolor(self.color, a), i * 2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(r, 16, 16)
        path = QPainterPath()
        path.addRoundedRect(r, 16, 16)
        bg = QLinearGradient(r.topLeft(), r.bottomRight())
        bg.setColorAt(0, QColor(30, 14, 44, 250))
        bg.setColorAt(1, QColor(12, 6, 20, 250))
        p.fillPath(path, bg)
        tint = QLinearGradient(r.topLeft(), r.topRight())
        tint.setColorAt(0, theme.qcolor(self.color, 55))
        tint.setColorAt(0.5, theme.qcolor(self.color, 0))
        p.fillPath(path, tint)
        p.setPen(QPen(theme.qcolor(self.color, 210), 1.2))
        p.drawRoundedRect(r, 16, 16)
        # pumpkin guardian
        p.drawPixmap(int(r.left() + 12), int(r.top() + 14), self._pumpkin)
        # countdown line
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(theme.qcolor(self.color, 200))
        w = (r.width() - 32) * self._remaining
        p.drawRoundedRect(QRectF(r.left() + 16, r.bottom() - 5, w, 2.5), 1.2, 1.2)


class Notifier:
    """Positions, stacks and animates the toasts."""

    def __init__(self):
        self.toasts: list[Toast] = []

    def show(self, payload: dict, actions: list[tuple[str, str, Callable]] | None = None,
             seconds: int = 10, sound: bool = True) -> Toast:
        while len(self.toasts) >= MAX_VISIBLE:
            self.toasts[0].dismiss()
        toast = Toast(self, payload, actions or [], seconds)
        toast.adjustSize()
        self.toasts.append(toast)
        self._layout(new=toast)
        toast.show()
        toast.start()
        if sound:
            play_alert_sound(payload.get("level", "info"))
        return toast

    def remove(self, toast: Toast) -> None:
        if toast in self.toasts:
            self.toasts.remove(toast)
            self._layout()

    def forget(self, toast: Toast) -> None:
        self.toasts = [t for t in self.toasts if t is not toast]

    def _layout(self, new: Toast | None = None) -> None:
        screen = QGuiApplication.primaryScreen()
        if not screen:
            return
        area = screen.availableGeometry()
        self.toasts = [t for t in self.toasts if isValid(t)]
        y = area.bottom() - MARGIN
        for toast in reversed(self.toasts):
            h = toast.sizeHint().height()
            target = QPoint(area.right() - WIDTH - MARGIN + 6, y - h)
            if toast is new:
                toast.move(target + QPoint(WIDTH + 40, 0))
                toast.setWindowOpacity(0.0)
                group = QParallelAnimationGroup(toast)
                slide = QPropertyAnimation(toast, b"pos", toast)
                slide.setDuration(380)
                slide.setEasingCurve(QEasingCurve.Type.OutCubic)
                slide.setEndValue(target)
                fade = QPropertyAnimation(toast, b"windowOpacity", toast)
                fade.setDuration(300)
                fade.setEndValue(1.0)
                group.addAnimation(slide)
                group.addAnimation(fade)
                group.start()
            else:
                move = QPropertyAnimation(toast, b"pos", toast)
                move.setDuration(220)
                move.setEasingCurve(QEasingCurve.Type.OutCubic)
                move.setEndValue(target)
                move.start()
            y -= h + 4
