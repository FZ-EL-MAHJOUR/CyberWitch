"""Downloads guardian: watches user-authorised folders for new files.

Uses *watchdog* (native ReadDirectoryChangesW on Windows). Only the folders
the user explicitly authorised are observed, non-recursively. Browsers write
downloads to temporary files (.crdownload, .part...) and rename them when
complete, so both "created" and "moved" events are handled and each file is
analysed once its size has stopped changing.
"""
from __future__ import annotations

import logging
import queue
import threading
import time
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

log = logging.getLogger(__name__)

TEMP_SUFFIXES = (".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload",
                 ".!ut", ".aria2", ".filepart", ".dtapart", ".temp")
IGNORED_NAMES = {"desktop.ini", "thumbs.db", ".ds_store"}
MAX_WAIT = 600  # seconds to wait for a file to finish downloading


def is_temporary(path: Path) -> bool:
    name = path.name.lower()
    return (name in IGNORED_NAMES or name.endswith(TEMP_SUFFIXES) or name.startswith("~$")
            or name.startswith(".~") or ":" in name)


class _Handler(FileSystemEventHandler):
    def __init__(self, enqueue: Callable[[Path], None]):
        self.enqueue = enqueue

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.enqueue(Path(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.enqueue(Path(event.dest_path))


class DownloadWatcher:
    """Observe folders and call ``on_file(path)`` for every new, complete file."""

    def __init__(self, on_file: Callable[[Path], None]):
        self.on_file = on_file
        self._observer: Observer | None = None
        self._queue: queue.Queue[Path] = queue.Queue()
        self._pending: dict[str, float] = {}
        self._recent: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self.folders: list[Path] = []

    @property
    def running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    def start(self, folders: list[str | Path]) -> list[Path]:
        self.stop()
        self.folders = [Path(f) for f in folders if Path(f).is_dir()]
        if not self.folders:
            return []
        self._stop = threading.Event()  # fresh event: a previous worker keeps its own (set) one
        observer = Observer()
        handler = _Handler(self._enqueue)
        for folder in self.folders:
            observer.schedule(handler, str(folder), recursive=False)
        observer.daemon = True
        observer.start()
        self._observer = observer
        self._worker = threading.Thread(target=self._run, args=(self._stop,),
                                        name="cw-downloads", daemon=True)
        self._worker.start()
        log.info("Downloads guardian watching: %s", ", ".join(map(str, self.folders)))
        return self.folders

    def stop(self) -> None:
        self._stop.set()
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except RuntimeError:
                pass
        self._observer = None

    # -------------------------------------------------------------- internal
    def _enqueue(self, path: Path) -> None:
        if is_temporary(path):
            return
        key = str(path).lower()
        with self._lock:
            if key in self._pending:
                return
            self._pending[key] = time.time()
        self._queue.put(path)

    def _run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                path = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            key = str(path).lower()
            try:
                if self._wait_complete(path):
                    mtime = path.stat().st_mtime
                    sig = f"{key}|{mtime}"
                    if self._recent.get(sig):
                        continue
                    self._recent[sig] = time.time()
                    if len(self._recent) > 500:
                        cutoff = time.time() - 3600
                        self._recent = {k: v for k, v in self._recent.items() if v > cutoff}
                    self.on_file(path)
                elif not path.exists():
                    # vanished right after download: most often removed by the system AV
                    self.on_file(path)
            except Exception:  # never let one file kill the guardian
                log.exception("Error while handling %s", path)
            finally:
                with self._lock:
                    self._pending.pop(key, None)

    def _wait_complete(self, path: Path) -> bool:
        """Wait until the file exists, can be opened and its size is stable."""
        start = time.time()
        last = -1
        stable = 0
        while time.time() - start < MAX_WAIT and not self._stop.is_set():
            if not path.exists():
                time.sleep(0.8)
                if not path.exists():
                    return False
                continue
            try:
                size = path.stat().st_size
                with open(path, "rb"):
                    pass
            except OSError:
                time.sleep(1.0)
                continue
            if size == last:
                stable += 1
                if stable >= 2:
                    return True
            else:
                stable = 0
                last = size
            time.sleep(0.7)
        return False
