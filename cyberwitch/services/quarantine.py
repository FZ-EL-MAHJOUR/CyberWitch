"""Quarantine vault.

Quarantined files are moved out of reach and their bytes are XOR-encoded so
they can neither be executed nor opened by accident. They can be restored to
their original location or permanently deleted.
"""
from __future__ import annotations

from ..i18n import _

import os
import shutil
import uuid
from pathlib import Path

XOR_KEY = 0xA5
CHUNK = 1024 * 1024


class QuarantineError(Exception):
    pass


def _xor_copy(src: Path, dst: Path) -> None:
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        for block in iter(lambda: fin.read(CHUNK), b""):
            fout.write(bytes(b ^ XOR_KEY for b in block))


class Quarantine:
    def __init__(self, db, folder: Path):
        self.db = db
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def isolate(self, path: str | Path, scan_id: int | None, sha256: str | None,
                reason: str) -> int:
        src = Path(path)
        if not src.exists():
            raise QuarantineError(_("Le fichier n'existe plus (déjà supprimé ou déplacé)."))
        stored = self.folder / f"{uuid.uuid4().hex}.cwq"
        try:
            _xor_copy(src, stored)
            os.remove(src)
        except PermissionError as exc:
            stored.unlink(missing_ok=True)
            raise QuarantineError(_("Le fichier est utilisé par un autre programme. Fermez-le puis"
                                  " réessayez.")) from exc
        except OSError as exc:
            stored.unlink(missing_ok=True)
            raise QuarantineError(_("Impossible d'isoler le fichier : {error}", error=exc)) from exc
        item_id = self.db.add_quarantine(scan_id, src.name, str(src), str(stored), sha256, reason)
        if scan_id:
            self.db.set_file_action(scan_id, "quarantined")
        return item_id

    def restore(self, item_id: int) -> Path:
        item = self.db.get_quarantine(item_id)
        if not item or item["status"] != "quarantined":
            raise QuarantineError(_("Élément introuvable dans la quarantaine."))
        target = Path(item["original_path"])
        if target.exists():
            target = target.with_name(_("{stem} (restauré){suffix}", stem=target.stem, suffix=target.suffix))
        target.parent.mkdir(parents=True, exist_ok=True)
        stored = Path(item["stored_path"])
        if not stored.exists():
            raise QuarantineError(_("Le fichier mis en quarantaine est introuvable."))
        _xor_copy(stored, target)
        stored.unlink(missing_ok=True)
        self.db.set_quarantine_status(item_id, "restored")
        if item.get("scan_id"):
            self.db.set_file_action(item["scan_id"], "restored")
        return target

    def delete(self, item_id: int) -> None:
        item = self.db.get_quarantine(item_id)
        if not item or item["status"] != "quarantined":
            raise QuarantineError(_("Élément introuvable dans la quarantaine."))
        Path(item["stored_path"]).unlink(missing_ok=True)
        self.db.set_quarantine_status(item_id, "deleted")
        if item.get("scan_id"):
            self.db.set_file_action(item["scan_id"], "deleted")

    @staticmethod
    def delete_file(path: str | Path) -> None:
        """Permanently delete a file in place (user-confirmed action)."""
        p = Path(path)
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()
