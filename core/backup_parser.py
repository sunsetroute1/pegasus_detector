"""
Extract unencrypted Android backup (.ab) payloads (zlib-compressed tar).
Encrypted backups are not supported.
"""

from __future__ import annotations

import io
import os
import struct
import tarfile
import tempfile
import zlib
from typing import Optional, Tuple


def parse_android_backup(ab_path: str) -> Tuple[Optional[str], str]:
    """
    Extract backup contents to a temporary directory.
    Returns (temp_dir_path, message). temp_dir_path is None on failure.
    """
    if not os.path.isfile(ab_path):
        return None, "Backup file not found."

    try:
        with open(ab_path, "rb") as f:
            header_line1 = f.readline()
            if header_line1 != b"ANDROID BACKUP\n":
                return None, "Not a valid ANDROID BACKUP file (wrong header)."

            version_line = f.readline()
            compression_line = f.readline()
            encryption_line = f.readline()

            try:
                version = int(version_line.strip() or b"0")
            except ValueError:
                version = 1
            try:
                compressed = int(compression_line.strip() or b"0")
            except ValueError:
                compressed = 0
            try:
                encrypted = int(encryption_line.strip() or b"0")
            except ValueError:
                encrypted = 0

            if encrypted != 0:
                return None, "Encrypted backups are not supported (set backup password to empty on device)."

            payload = f.read()
    except OSError as e:
        return None, f"Cannot read backup: {e}"

    if compressed == 1:
        try:
            decompressed = zlib.decompress(payload)
        except zlib.error as e:
            return None, f"Zlib decompress failed: {e}"
    elif compressed == 0:
        decompressed = payload
    else:
        return None, f"Unknown compression flag: {compressed}"

    if version < 1 or version > 5:
        pass  # still try tar

    tmp = tempfile.mkdtemp(prefix="pd_backup_")
    try:
        with tarfile.open(fileobj=io.BytesIO(decompressed), mode="r:*") as tar:
            tar.extractall(tmp)
    except tarfile.TarError as e:
        try:
            os.rmdir(tmp)
        except OSError:
            pass
        return None, f"Backup payload is not a valid tar archive: {e}"

    return tmp, f"Extracted backup v{version} to temp workspace."
