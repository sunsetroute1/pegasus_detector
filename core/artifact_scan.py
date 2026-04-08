"""
Scan bugreport zips and extracted directories for IoC matches in text content.
"""

from __future__ import annotations

import os
import zipfile
from typing import List, Tuple

from core.ioc_engine import IoC, IoCEngine
from core.text_ioc_matcher import find_ioc_hits_in_text

# Skip very large members to avoid memory spikes
_MAX_UNZIP_BYTES = 2 * 1024 * 1024
_TEXT_SUFFIXES = (
    ".txt", ".log", ".xml", ".prop", ".csv", ".json", ".html", ".htm",
    ".rc", ".conf", ".config",
)


def _is_probably_text(name: str) -> bool:
    lower = name.lower()
    if any(lower.endswith(s) for s in _TEXT_SUFFIXES):
        return True
    if "log" in lower or "bugreport" in lower or "dumpsys" in lower or "dumpstate" in lower:
        return True
    base = lower.rsplit("/", 1)[-1]
    return "." not in base


def scan_zip_for_iocs(
    zip_path: str,
    ioc: IoCEngine,
    max_hits_total: int = 120,
) -> List[Tuple[str, str, IoC]]:
    """
    Returns list of (archive_member_path, snippet, ioc) for hits inside the zip.
    """
    hits: List[Tuple[str, str, IoC]] = []
    if not os.path.isfile(zip_path):
        return hits

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if info.file_size > _MAX_UNZIP_BYTES:
                    continue
                name = info.filename
                if not _is_probably_text(name):
                    continue
                try:
                    raw = zf.read(info)
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    continue
                try:
                    text = raw.decode("utf-8", errors="replace")
                except Exception:
                    continue
                found = find_ioc_hits_in_text(ioc, text, max_hits=40)
                for snippet, match_ioc in found:
                    hits.append((name, snippet, match_ioc))
                    if len(hits) >= max_hits_total:
                        return hits
    except (zipfile.BadZipFile, OSError):
        return hits

    return hits


def scan_directory_for_iocs(
    root_dir: str,
    ioc: IoCEngine,
    max_files: int = 400,
    max_hits_total: int = 120,
) -> List[Tuple[str, str, IoC]]:
    """Walk extracted backup tree; returns (relative_path, snippet, ioc)."""
    hits: List[Tuple[str, str, IoC]] = []
    if not root_dir or not os.path.isdir(root_dir):
        return hits

    seen_files = 0
    for dirpath, _dirnames, filenames in os.walk(root_dir):
        for fn in filenames:
            if seen_files >= max_files:
                return hits
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root_dir)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if size > _MAX_UNZIP_BYTES:
                continue
            if not _is_probably_text(fn):
                continue
            try:
                with open(path, "rb") as f:
                    raw = f.read()
            except OSError:
                continue
            try:
                text = raw.decode("utf-8", errors="replace")
            except Exception:
                continue
            seen_files += 1
            found = find_ioc_hits_in_text(ioc, text, max_hits=30)
            for snippet, match_ioc in found:
                hits.append((rel.replace("\\", "/"), snippet, match_ioc))
                if len(hits) >= max_hits_total:
                    return hits

    return hits
