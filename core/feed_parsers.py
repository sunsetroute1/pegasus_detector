"""
Parse public IoC feeds (STIX 2, plain-text domains, CSV) into normalized dict entries.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Dict, List, Optional

# STIX 2 indicator patterns (best-effort; full STIX pattern grammar not implemented)
# STIX patterns often use value='x' or value = 'x' (spaces optional around =)
_STIX_DOMAIN_SQ = re.compile(
    r"domain-name\s*:\s*value\s*=\s*'([^']+)'", re.IGNORECASE
)
_STIX_DOMAIN_DQ = re.compile(
    r'domain-name\s*:\s*value\s*=\s*"([^"]+)"', re.IGNORECASE
)
_STIX_IPV4_SQ = re.compile(
    r"ipv4-addr\s*:\s*value\s*=\s*'([^']+)'", re.IGNORECASE
)
_STIX_IPV4_DQ = re.compile(
    r'ipv4-addr\s*:\s*value\s*=\s*"([^"]+)"', re.IGNORECASE
)
_STIX_IPV6_SQ = re.compile(
    r"ipv6-addr\s*:\s*value\s*=\s*'([^']+)'", re.IGNORECASE
)
_STIX_IPV6_DQ = re.compile(
    r'ipv6-addr\s*:\s*value\s*=\s*"([^"]+)"', re.IGNORECASE
)
_STIX_MD5 = re.compile(
    r"(?:MD5|md5)\s*=\s*'([a-fA-F0-9]{32})'", re.IGNORECASE
)
_STIX_SHA256 = re.compile(
    r"(?:SHA-256|SHA256)\s*=\s*'([a-fA-F0-9]{64})'", re.IGNORECASE
)
_STIX_URL_SQ = re.compile(r"url\s*:\s*value\s*=\s*'([^']+)'", re.IGNORECASE)
_STIX_FILE_PATH_SQ = re.compile(
    r"file\s*:\s*name\s*=\s*'([^']+)'", re.IGNORECASE
)
_STIX_PROCESS_SQ = re.compile(
    r"process\s*:\s*name\s*=\s*'([^']+)'", re.IGNORECASE
)


def _normalize_ip(raw: str) -> Optional[str]:
    raw = raw.strip()
    if not raw:
        return None
    if "/" in raw:
        raw = raw.split("/", 1)[0].strip()
    return raw or None


def parse_stix2_json(
    text: str,
    source_key: str,
    default_campaign: str = "",
) -> List[Dict[str, Any]]:
    """
    Extract IoC-like entries from STIX 2 JSON (bundle or single object).
    Returns dicts: value, type (domain|ip|hash_md5|hash_sha256|url|filepath|process), campaign?, description?
    """
    out: List[Dict[str, Any]] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return out

    objects: List[Dict[str, Any]]
    if isinstance(data, dict) and data.get("type") == "bundle" and isinstance(
        data.get("objects"), list
    ):
        objects = data["objects"]
    elif isinstance(data, dict):
        objects = [data]
    else:
        return out

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "indicator":
            continue
        pattern = obj.get("pattern") or ""
        if not isinstance(pattern, str):
            continue
        name = obj.get("name") or ""
        desc = obj.get("description") or ""
        labels = obj.get("labels") or []
        campaign = default_campaign
        if isinstance(labels, list) and labels:
            campaign = str(labels[0])

        def add(value: str, t: str, conf: float = 0.9):
            v = (value or "").strip()
            if not v or len(v) > 2048:
                return
            out.append(
                {
                    "value": v,
                    "type": t,
                    "source": source_key,
                    "campaign": campaign,
                    "description": " ".join(
                        x for x in (str(name), str(desc)) if x
                    ).strip()[:2000],
                    "confidence": conf,
                }
            )

        for rx, t in (
            (_STIX_DOMAIN_SQ, "domain"),
            (_STIX_DOMAIN_DQ, "domain"),
            (_STIX_URL_SQ, "url"),
            (_STIX_MD5, "hash_md5"),
            (_STIX_SHA256, "hash_sha256"),
            (_STIX_FILE_PATH_SQ, "filepath"),
            (_STIX_PROCESS_SQ, "process"),
        ):
            for m in rx.finditer(pattern):
                add(m.group(1), t)

        for rx in (_STIX_IPV4_SQ, _STIX_IPV4_DQ, _STIX_IPV6_SQ, _STIX_IPV6_DQ):
            for m in rx.finditer(pattern):
                ip = _normalize_ip(m.group(1))
                if ip:
                    add(ip, "ip", 0.95)

    return out


def parse_domain_list(text: str, source_key: str, campaign: str = "") -> List[Dict[str, Any]]:
    """One domain per line; # comments and empty lines skipped."""
    out: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("domain"):
            parts = line.split(None, 1)
            if len(parts) > 1:
                line = parts[1].strip()
        out.append(
            {
                "value": line,
                "type": "domain",
                "source": source_key,
                "campaign": campaign,
                "confidence": 0.85,
            }
        )
    return out


def parse_citizenlab_csv(
    text: str, source_key: str, default_campaign: str = "Citizen Lab"
) -> List[Dict[str, Any]]:
    """
    Best-effort CSV: look for columns containing domain, ip, indicator, hash, type.
    """
    out: List[Dict[str, Any]] = []
    f = io.StringIO(text)
    try:
        sample = text[:4096]
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(f, dialect=dialect)
    if not reader.fieldnames:
        return out

    fields_lower = {n.lower(): n for n in reader.fieldnames if n}

    def pick(*candidates: str) -> Optional[str]:
        for c in candidates:
            for k, v in fields_lower.items():
                if c in k:
                    return v
        return None

    col_domain = pick("domain", "hostname", "host")
    col_ip = pick("ip", "ipv4", "address")
    col_ind = pick("indicator", "ioc", "value")
    col_type = pick("type", "ioc_type")
    col_hash = pick("hash", "md5", "sha256")

    for row in reader:
        if not row:
            continue
        ctype = (row.get(col_type) or "").lower() if col_type else ""
        val = (row.get(col_ind) or "").strip() if col_ind else ""
        if col_domain and row.get(col_domain):
            d = row[col_domain].strip()
            if d:
                out.append(
                    {
                        "value": d,
                        "type": "domain",
                        "source": source_key,
                        "campaign": default_campaign,
                        "confidence": 0.85,
                    }
                )
        if col_ip and row.get(col_ip):
            ip = _normalize_ip(row[col_ip])
            if ip:
                out.append(
                    {
                        "value": ip,
                        "type": "ip",
                        "source": source_key,
                        "campaign": default_campaign,
                        "confidence": 0.85,
                    }
                )
        if col_hash and row.get(col_hash):
            h = row[col_hash].strip().lower()
            if len(h) == 32:
                t = "hash_md5"
            elif len(h) == 64:
                t = "hash_sha256"
            else:
                t = "hash_md5" if len(h) < 48 else "hash_sha256"
            out.append(
                {
                    "value": h,
                    "type": t,
                    "source": source_key,
                    "campaign": default_campaign,
                    "confidence": 0.8,
                }
            )
        if val and not col_domain and not col_ip:
            if "domain" in ctype or ctype == "fqdn":
                out.append(
                    {
                        "value": val,
                        "type": "domain",
                        "source": source_key,
                        "campaign": default_campaign,
                        "confidence": 0.8,
                    }
                )
            elif "ip" in ctype:
                ip = _normalize_ip(val)
                if ip:
                    out.append(
                        {
                            "value": ip,
                            "type": "ip",
                            "source": source_key,
                            "campaign": default_campaign,
                            "confidence": 0.8,
                        }
                    )
    return out


def guess_format_from_url(url: str) -> str:
    u = url.lower()
    if u.endswith(".stix2") or "stix" in u:
        return "stix2"
    if u.endswith(".csv"):
        return "csv"
    return "domains"
