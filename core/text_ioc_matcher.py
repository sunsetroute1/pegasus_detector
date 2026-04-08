"""
Scan arbitrary text (bugreport, extracted backup files) for IoC hits.
"""

from __future__ import annotations

import re
from typing import List, Tuple

from core.ioc_engine import IoC, IoCEngine, IoCType

_DOMAIN_LIKE = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b"
)
_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)
_HEX_MD5 = re.compile(r"\b[a-f0-9]{32}\b", re.IGNORECASE)
_HEX_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE)


def find_ioc_hits_in_text(
    ioc: IoCEngine,
    text: str,
    max_hits: int = 80,
) -> List[Tuple[str, IoC]]:
    """
    Return up to max_hits (context_snippet, matched_ioc) pairs; deduped by (ioc.value, ioc.ioc_type).
    """
    seen = set()
    hits: List[Tuple[str, IoC]] = []

    def add(snippet: str, match_ioc: IoC):
        if len(hits) >= max_hits:
            return
        key = (match_ioc.value.lower(), match_ioc.ioc_type)
        if key in seen:
            return
        seen.add(key)
        short = snippet.replace("\n", " ").strip()
        if len(short) > 200:
            short = short[:197] + "..."
        hits.append((short, match_ioc))

    for m in _IPV4.finditer(text):
        ip = m.group(0)
        hit = ioc.check_ip(ip)
        if hit:
            start = max(0, m.start() - 40)
            end = min(len(text), m.end() + 40)
            add(text[start:end], hit)

    for m in _DOMAIN_LIKE.finditer(text):
        d = m.group(0)
        hit = ioc.check_domain(d)
        if hit:
            start = max(0, m.start() - 40)
            end = min(len(text), m.end() + 40)
            add(text[start:end], hit)

    for m in _HEX_MD5.finditer(text):
        h = m.group(0).lower()
        hit = ioc.check_hash(h)
        if hit and hit.ioc_type == IoCType.FILE_HASH_MD5:
            add(f"md5:{h}", hit)

    for m in _HEX_SHA256.finditer(text):
        h = m.group(0).lower()
        hit = ioc.check_hash(h)
        if hit and hit.ioc_type == IoCType.FILE_HASH_SHA256:
            add(f"sha256:{h}", hit)

    text_lower = text.lower()
    for i in ioc.iocs:
        if i.ioc_type != IoCType.PROCESS_NAME:
            continue
        proc = i.value
        if len(proc) < 3:
            continue
        if proc.lower() in text_lower:
            add(f"process mention: {proc}", i)

    return hits
