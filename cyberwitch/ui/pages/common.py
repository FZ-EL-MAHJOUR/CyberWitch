"""Helpers shared by pages: history tables, verdict pills, dialogs."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QHBoxLayout, QHeaderView, QMessageBox, QTableWidget, QTableWidgetItem,
    QWidget,
)

from ...i18n import N_, _
from ...engines.common import verdict_label
from ..widgets import Pill

VERDICT_TO_LEVEL = {"dangerous": "danger", "suspicious": "warning", "clean": "protected",
                    "unknown": "info"}
ORIGIN_LABELS = {"manual": N_("Manuel"), "extension": N_("Navigateur"), "watcher": N_("Gardien"),
                 "folder_scan": N_("Analyse dossier"), "email": N_("Message")}
ACTION_LABELS = {"none": "—", "quarantined": N_("En quarantaine"), "deleted": N_("Supprimé"),
                 "restored": N_("Restauré"), "ignored": N_("Ignoré")}


def verdict_pill(verdict: str) -> QWidget:
    holder = QWidget()
    lay = QHBoxLayout(holder)
    lay.setContentsMargins(6, 0, 6, 0)
    lay.addWidget(Pill(verdict_label(verdict),
                       VERDICT_TO_LEVEL.get(verdict, "info")))
    lay.addStretch(1)
    return holder


class HistoryTable(QTableWidget):
    def __init__(self, headers: list[str], stretch_col: int = 1):
        super().__init__(0, len(headers))
        self.setHorizontalHeaderLabels(headers)
        self.verticalHeader().setVisible(False)
        self.setShowGrid(False)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setWordWrap(False)
        self.setAlternatingRowColors(True)
        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for i in range(len(headers)):
            header.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(stretch_col, QHeaderView.ResizeMode.Stretch)
        self.verticalHeader().setDefaultSectionSize(42)
        self.setMinimumHeight(200)

    def add_row(self, values: list, widgets: dict[int, QWidget] | None = None,
                data=None, tooltip: str = "") -> int:
        r = self.rowCount()
        self.insertRow(r)
        for c, v in enumerate(values):
            item = QTableWidgetItem("" if v is None else str(v))
            if data is not None and c == 0:
                item.setData(Qt.ItemDataRole.UserRole, data)
            if tooltip:
                item.setToolTip(tooltip)
            self.setItem(r, c, item)
        for c, w in (widgets or {}).items():
            self.setCellWidget(r, c, w)
        return r

    def selected_data(self):
        rows = self.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.item(rows[0].row(), 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def fit_height(self, max_rows: int = 10) -> None:
        rows = min(max(self.rowCount(), 3), max_rows)
        self.setFixedHeight(self.horizontalHeader().height() + rows * 42 + 6)


def confirm(parent, title: str, text: str, ok: str = N_("Confirmer")) -> bool:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(QMessageBox.Icon.Warning)
    yes = box.addButton(_(ok), QMessageBox.ButtonRole.AcceptRole)
    yes.setObjectName("Danger")
    box.addButton(_("Annuler"), QMessageBox.ButtonRole.RejectRole)
    box.exec()
    return box.clickedButton() is yes


def info(parent, title: str, text: str, error: bool = False) -> None:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(QMessageBox.Icon.Critical if error else QMessageBox.Icon.Information)
    box.addButton("OK", QMessageBox.ButtonRole.AcceptRole)
    box.exec()
