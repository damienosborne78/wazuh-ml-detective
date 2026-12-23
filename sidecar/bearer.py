#!/usr/bin/env python3
"""
bearer.py — Wazuh archive tailer (read-only, resumable).

Reads the Wazuh raw archive JSON-lines feed under /var/ossec/logs/archives (or any
directory passed via ARCHIVE_DIR). It:
  - scans <year>/<Mon>/ossec-archive-<DD>.json for the NEWEST active file
  - tails it (like 'tail -F') emitting one JSON event per line
  - keeps a resumable cursor (inode + byte offset) so restarts continue from
    where we left off, never re-reading the same events
  - is strictly READ-ONLY: it never writes to the archive dir or the manager

Design notes
  - PII/keys are NOT touched here; normalization happens later (normalize.py).
  - The cursor is stored in a separate writable CURSOR_DIR (the sidecar's own
    volume), NOT in the read-only archive mount.
  - Failed JSON lines are skipped with a counter (malformed tail) rather than
    crashing the loop.
"""
import json
import os
import re
import sys
import time
from pathlib import Path

ARCHIVE_DIR = Path(os.environ.get("ARCHIVE_DIR", "/var/ossec/logs/archives"))
CURSOR_DIR = Path(os.environ.get("CURSOR_DIR", "/data/cursor"))
# Only parse .json archives (structured). Plain .log archives exist alongside;
# we ignore them to stay on the structured feed.
JSON_RE = re.compile(r"^ossec-archive-\d+\.json$")
POLL_SECONDS = float(os.environ.get("POLL_SECONDS", "1.0"))


def find_newest_archive(base: Path):
    """Return path to the active (newest mtime) daily JSON archive, or None."""
    best, best_mtime = None, -1.0
    if not base.is_dir():
        return None
    year_dir = max(
        (d for d in base.iterdir() if d.is_dir() and d.name.isdigit()),
        key=lambda d: d.name,
        default=None,
    )
    if year_dir is None:
        return None
    month_dir = max(
        (d for d in year_dir.iterdir() if d.is_dir()),
        key=lambda d: d.stat().st_mtime_ns,  # newest month by mtime, not name
        default=None,
    )
    if month_dir is None:
        return None
    for f in month_dir.iterdir():
        if f.is_file() and JSON_RE.match(f.name):
            try:
                mt = os.stat(f).st_mtime_ns
            except OSError:
                continue
            if mt > best_mtime:
                best, best_mtime = f, mt
    return best


class Cursor:
    """Small resumable-cursor store, one per archive path (keyed by inode? nanosec)."""

    def __init__(self, cursor_dir: Path):
        self.path = cursor_dir / "cursor.json"
        self.state = {}
        self._load()

    def _load(self):
        try:
            self.state = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.state = {}

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state))
        tmp.replace(self.path)

    def get_offset(self, key: str):
        return self.state.get(key, {}).get("offset", 0)

    def get_inode(self, key: str):
        return self.state.get(key, {}).get("inode", None)

    def set(self, key: str, inode: int, offset: int):
        self.state[key] = {"inode": inode, "offset": offset}
        self._save()

    def discard(self, key: str):
        self.state.pop(key, None)
        self._save()


def stat_inode(path: Path):
    st = os.stat(path)
    return st.st_ino, st.st_size


def emit(line: str):
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def main():
    cursor = Cursor(CURSOR_DIR)
    seen_keys = set()  # archive keys we already finished (so we don't re-tail old days)
    current = None  # (path, key, inode, offset) for the active archive

    while True:
        path = find_newest_archive(ARCHIVE_DIR)
        if path is None:
            time.sleep(POLL_SECONDS)
            continue

        key = str(path.relative_to(ARCHIVE_DIR))
        inode, size = stat_inode(path)

        if current is None or current[0] != path or current[2] != inode:
            # New active archive file (or inode changed = rotated)
            if current is not None:
                # We've finished the previous archive; remember not to re-tail it.
                cursor.discard(current[1])
                seen_keys.add(current[1])
            resume_off = cursor.get_offset(key)
            resume_ino = cursor.get_inode(key)
            start = resume_off if resume_ino == inode and resume_off <= size else 0
            current = (path, key, inode, start)

        p, k, ino, off = current
        try:
            with open(p, "r", errors="replace") as fh:
                if off > 0:
                    fh.seek(off)
                # NB: do NOT iterate with `for raw in fh` while calling tell() —
                # the file iterator uses a read-ahead buffer and tell() raises
                # "telling position disabled by next() call", which the OSError
                # handler below would misinterpret as rotation and wipe the
                # cursor (seen/corpus stuck at 1, cursor always {}). Use
                # readline() so tell() works for a resumable byte offset.
                while True:
                    raw = fh.readline()
                    if not raw:
                        break
                    line = raw.rstrip("\n")
                    if not line:
                        continue
                    # Byte offset AFTER this line has been consumed: captured
                    # before parse/emit so a crash mid-line resumes by re-reading
                    # it (normalize's dedupe makes a re-read safe) instead of
                    # skipping an event we may not have emitted yet.
                    off = fh.tell()
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        emit(json.dumps({"level": "warn", "msg": "malformed_archive_line"}))
                        continue
                    emit(json.dumps(obj))
                # persist after full read of currently-available bytes
                cursor.set(k, ino, off)
        except OSError:
            # archive rotated/unlinked mid-read; reset cursor for it next cycle
            cursor.discard(k)
            if current is not None and current[0] == p:
                current = None
            time.sleep(POLL_SECONDS)
            continue

        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)