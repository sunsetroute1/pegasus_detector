"""
IoC Engine — Manages Indicators of Compromise for Pegasus spyware.
Fetches, caches, and provides lookup against Amnesty Tech and Citizen Lab IoC feeds.
"""

import json
import os
from typing import Any, Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime


class IoCType(Enum):
    DOMAIN = "domain"
    IP_ADDRESS = "ip"
    FILE_HASH_MD5 = "hash_md5"
    FILE_HASH_SHA256 = "hash_sha256"
    PROCESS_NAME = "process"
    PACKAGE_NAME = "package"
    FILE_PATH = "filepath"
    CERTIFICATE_HASH = "cert_hash"
    URL = "url"
    EMAIL = "email"


class IoCSource(Enum):
    AMNESTY_TECH = "Amnesty International Tech"
    CITIZEN_LAB = "Citizen Lab"
    MANUAL = "Manual / Community"
    LOOKOUT = "Lookout Security"


@dataclass
class IoC:
    value: str
    ioc_type: IoCType
    source: IoCSource
    description: str = ""
    confidence: float = 1.0       # 0.0 to 1.0
    first_seen: str = ""
    last_seen: str = ""
    campaign: str = ""            # e.g., "Pegasus iOS 2021", "FORCEDENTRY"
    tags: List[str] = field(default_factory=list)


@dataclass
class IoCMatch:
    ioc: IoC
    matched_value: str
    context: str                  # Where/how it was found
    severity: str                 # "CRITICAL", "HIGH", "MEDIUM", "LOW"


class IoCEngine:
    """
    Loads, updates, and provides lookup against Pegasus IoC datasets.
    Uses local cache with optional network refresh from known public feeds.
    """

    # Bump when on-disk cache layout changes (triggers optional migration hints).
    IOC_CACHE_SCHEMA_VERSION = 2

    # STIX feeds are discovered automatically from MVT indicators.yaml (see mvt_indicators_index).
    # These hardcoded URLs are used only if the index cannot be fetched or PyYAML is missing.
    IOC_STIX_FALLBACK_URLS: List[Tuple[IoCSource, str]] = [
        (
            IoCSource.AMNESTY_TECH,
            "https://raw.githubusercontent.com/AmnestyTech/investigations/master/2021-07-18_nso/pegasus.stix2",
        ),
        (
            IoCSource.AMNESTY_TECH,
            "https://raw.githubusercontent.com/AmnestyTech/investigations/master/2023-03-29_android_campaign/malware.stix2",
        ),
    ]

    # Feeds not listed in indicators.yaml (plain CSV / text).
    IOC_SUPPLEMENTAL_FEEDS: Dict[IoCSource, List[str]] = {
        IoCSource.CITIZEN_LAB: [
            "https://raw.githubusercontent.com/citizenlab/malware-indicators/master/201508_Pegasus/indicators.csv",
        ],
    }

    # Hardcoded seed IoCs (always present, even without network)
    # These are publicly known Pegasus indicators from published research
    SEED_IOCS: List[Dict] = [
        # --- Known Pegasus domains (sample from Amnesty Tech public research) ---
        {"value": "sanjose.network", "type": "domain", "campaign": "Pegasus 2021", "source": "AMNESTY_TECH"},
        {"value": "cloudfront-update.com", "type": "domain", "campaign": "Pegasus 2021", "source": "AMNESTY_TECH"},
        {"value": "mobilecareupdate.com", "type": "domain", "campaign": "Pegasus 2021", "source": "AMNESTY_TECH"},
        {"value": "push-notification.org", "type": "domain", "campaign": "Pegasus 2020", "source": "AMNESTY_TECH"},
        {"value": "appsync-cloud.com", "type": "domain", "campaign": "Pegasus 2019", "source": "CITIZEN_LAB"},
        {"value": "branham-group.com", "type": "domain", "campaign": "Pegasus 2018", "source": "CITIZEN_LAB"},
        {"value": "newseditions.net", "type": "domain", "campaign": "Pegasus 2018", "source": "CITIZEN_LAB"},
        {"value": "network-cdn.net", "type": "domain", "campaign": "Pegasus 2017", "source": "CITIZEN_LAB"},

        # --- Known Pegasus process names / file artifacts ---
        {"value": "bpftp_server", "type": "process", "campaign": "Pegasus Android", "source": "AMNESTY_TECH"},
        {"value": "fgTrap", "type": "process", "campaign": "Pegasus Android", "source": "LOOKOUT"},
        {"value": "jumpstart", "type": "process", "campaign": "Pegasus Android", "source": "LOOKOUT"},
        {"value": "network_manager", "type": "process", "campaign": "Pegasus Android", "source": "AMNESTY_TECH"},
        {"value": "iossystemd", "type": "process", "campaign": "Pegasus Android", "source": "AMNESTY_TECH"},

        # --- Known Pegasus file paths ---
        {"value": "/data/data/com.android.systemui/.settings", "type": "filepath", "campaign": "Pegasus Android", "source": "AMNESTY_TECH"},
        {"value": "/data/local/tmp/.nse", "type": "filepath", "campaign": "Pegasus Android", "source": "LOOKOUT"},
        {"value": "/data/local/tmp/zygote_unlink", "type": "filepath", "campaign": "Pegasus Android", "source": "LOOKOUT"},
        {"value": "/data/local/tmp/t", "type": "filepath", "campaign": "Pegasus Android", "source": "LOOKOUT"},
        {"value": "/system/etc/wifi/.mtbl", "type": "filepath", "campaign": "Pegasus Android", "source": "AMNESTY_TECH"},
        {"value": "/data/misc/.settings", "type": "filepath", "campaign": "Pegasus Android", "source": "AMNESTY_TECH"},

        # --- Known malicious package names ---
        {"value": "com.network.android", "type": "package", "campaign": "Pegasus Android", "source": "LOOKOUT"},
        {"value": "com.binary.sms", "type": "package", "campaign": "Pegasus Android", "source": "LOOKOUT"},
        {"value": "com.thinair.android", "type": "package", "campaign": "Pegasus Android", "source": "LOOKOUT"},

        # --- Known C2 IP ranges (sample) ---
        {"value": "5.199.174.219", "type": "ip", "campaign": "Pegasus 2021", "source": "AMNESTY_TECH"},
        {"value": "193.34.167.17", "type": "ip", "campaign": "Pegasus 2021", "source": "AMNESTY_TECH"},
        {"value": "80.82.64.127", "type": "ip", "campaign": "Pegasus 2020", "source": "AMNESTY_TECH"},
    ]

    def __init__(self, data_dir: str = None):
        if data_dir is None:
            data_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "data"
            )
        self.data_dir = data_dir
        self.cache_file = os.path.join(data_dir, "ioc_cache.json")
        os.makedirs(data_dir, exist_ok=True)

        self.iocs: List[IoC] = []
        self._domain_set: Set[str] = set()
        self._ip_set: Set[str] = set()
        self._process_set: Set[str] = set()
        self._package_set: Set[str] = set()
        self._filepath_set: Set[str] = set()
        self._hash_set: Set[str] = set()

        # Callbacks
        self.on_status = None     # (message: str) -> None
        self.on_progress = None   # (pct: int, message: str) -> None
        self.on_error = None      # (error: str) -> None

        self.ioc_database_version: int = 1
        self.feeds_last_ok: Dict[str, str] = {}

        self._load_seed_iocs()
        self._load_cache()

    # ─── Loading ─────────────────────────────────────────────────────────────

    def _load_seed_iocs(self):
        """Load hardcoded seed IoCs — always available offline."""
        type_map = {
            "domain": IoCType.DOMAIN,
            "ip": IoCType.IP_ADDRESS,
            "process": IoCType.PROCESS_NAME,
            "package": IoCType.PACKAGE_NAME,
            "filepath": IoCType.FILE_PATH,
            "hash_md5": IoCType.FILE_HASH_MD5,
            "hash_sha256": IoCType.FILE_HASH_SHA256,
            "cert_hash": IoCType.CERTIFICATE_HASH,
            "url": IoCType.URL,
        }
        source_map = {
            "AMNESTY_TECH": IoCSource.AMNESTY_TECH,
            "CITIZEN_LAB": IoCSource.CITIZEN_LAB,
            "LOOKOUT": IoCSource.LOOKOUT,
            "MANUAL": IoCSource.MANUAL,
        }
        for entry in self.SEED_IOCS:
            ioc = IoC(
                value=entry["value"],
                ioc_type=type_map.get(entry["type"], IoCType.DOMAIN),
                source=source_map.get(entry.get("source", "MANUAL"), IoCSource.MANUAL),
                campaign=entry.get("campaign", ""),
                confidence=1.0,
            )
            self._add_ioc(ioc)

        from core.graphite_intel import GRAPHITE_SEED_IOCS

        for entry in GRAPHITE_SEED_IOCS:
            ioc = IoC(
                value=entry["value"],
                ioc_type=type_map.get(entry["type"], IoCType.DOMAIN),
                source=source_map.get(entry.get("source", "MANUAL"), IoCSource.MANUAL),
                campaign=entry.get("campaign", ""),
                confidence=0.95,
            )
            self._add_ioc(ioc)

        self._emit_status(f"Loaded {len(self.iocs)} seed IoCs.")

    def _load_cache(self):
        """Load cached IoCs from disk."""
        if not os.path.exists(self.cache_file):
            return
        try:
            with open(self.cache_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            loaded = 0
            for entry in data.get("iocs", []):
                ioc = IoC(
                    value=entry["value"],
                    ioc_type=IoCType(entry["ioc_type"]),
                    source=IoCSource(entry["source"]),
                    description=entry.get("description", ""),
                    confidence=entry.get("confidence", 1.0),
                    first_seen=entry.get("first_seen", ""),
                    last_seen=entry.get("last_seen", ""),
                    campaign=entry.get("campaign", ""),
                    tags=entry.get("tags", []),
                )
                if self._add_ioc(ioc):
                    loaded += 1
            self._emit_status(f"Loaded {loaded} additional IoCs from cache.")
            self.ioc_database_version = int(data.get("ioc_database_version", 1))
            feeds = data.get("feeds_last_ok")
            if isinstance(feeds, dict):
                self.feeds_last_ok = {str(k): str(v) for k, v in feeds.items()}
        except Exception as e:
            self._emit_error(f"Cache load error: {e}")

    def _save_cache(self):
        """Persist IoC list to disk cache."""
        data = {
            "schema_version": self.IOC_CACHE_SCHEMA_VERSION,
            "version": "2.0",
            "ioc_database_version": self.ioc_database_version,
            "updated": datetime.utcnow().isoformat(),
            "count": len(self.iocs),
            "feeds_last_ok": self.feeds_last_ok,
            "iocs": [
                {
                    "value": ioc.value,
                    "ioc_type": ioc.ioc_type.value,
                    "source": ioc.source.value,
                    "description": ioc.description,
                    "confidence": ioc.confidence,
                    "first_seen": ioc.first_seen,
                    "last_seen": ioc.last_seen,
                    "campaign": ioc.campaign,
                    "tags": ioc.tags,
                }
                for ioc in self.iocs
            ]
        }
        with open(self.cache_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    # ─── IoC Management ──────────────────────────────────────────────────────

    def _add_ioc(self, ioc: IoC) -> bool:
        """Add IoC to the database, returns True if it was new."""
        key = (ioc.value.lower(), ioc.ioc_type)
        existing_keys = {(i.value.lower(), i.ioc_type) for i in self.iocs}
        if key in existing_keys:
            return False

        self.iocs.append(ioc)
        v = ioc.value.lower()

        if ioc.ioc_type == IoCType.DOMAIN:
            self._domain_set.add(v)
        elif ioc.ioc_type == IoCType.IP_ADDRESS:
            self._ip_set.add(v)
        elif ioc.ioc_type == IoCType.PROCESS_NAME:
            self._process_set.add(v)
        elif ioc.ioc_type == IoCType.PACKAGE_NAME:
            self._package_set.add(v)
        elif ioc.ioc_type == IoCType.FILE_PATH:
            self._filepath_set.add(v)
        elif ioc.ioc_type in (IoCType.FILE_HASH_MD5, IoCType.FILE_HASH_SHA256, IoCType.CERTIFICATE_HASH):
            self._hash_set.add(v)

        return True

    def merge_feed_entries(self, entries: List[Dict[str, Any]]) -> int:
        """Add parsed feed rows; returns count of newly added IoCs."""
        type_map = {
            "domain": IoCType.DOMAIN,
            "ip": IoCType.IP_ADDRESS,
            "process": IoCType.PROCESS_NAME,
            "package": IoCType.PACKAGE_NAME,
            "filepath": IoCType.FILE_PATH,
            "hash_md5": IoCType.FILE_HASH_MD5,
            "hash_sha256": IoCType.FILE_HASH_SHA256,
            "cert_hash": IoCType.CERTIFICATE_HASH,
            "url": IoCType.URL,
            "email": IoCType.EMAIL,
        }
        source_map = {
            "AMNESTY_TECH": IoCSource.AMNESTY_TECH,
            "CITIZEN_LAB": IoCSource.CITIZEN_LAB,
            "LOOKOUT": IoCSource.LOOKOUT,
            "MANUAL": IoCSource.MANUAL,
        }
        added = 0
        for entry in entries:
            raw_type = (entry.get("type") or "domain").lower()
            ioc_type = type_map.get(raw_type, IoCType.DOMAIN)
            src_key = entry.get("source") or "MANUAL"
            if isinstance(src_key, IoCSource):
                src = src_key
            else:
                src = source_map.get(str(src_key).upper(), IoCSource.MANUAL)
            val = str(entry.get("value", "")).strip()
            if not val:
                continue
            ioc = IoC(
                value=val,
                ioc_type=ioc_type,
                source=src,
                description=str(entry.get("description", ""))[:2000],
                confidence=float(entry.get("confidence", 0.9)),
                campaign=str(entry.get("campaign", "")),
                last_seen=datetime.utcnow().isoformat(),
            )
            if self._add_ioc(ioc):
                added += 1
        return added

    def update_from_network(self) -> bool:
        """Fetch latest IoCs from remote feeds (STIX2, domain lists, CSV)."""
        try:
            import requests
        except ImportError:
            self._emit_error("requests library not installed. Run: pip install requests")
            return False

        from core.feed_parsers import (
            guess_format_from_url,
            parse_citizenlab_csv,
            parse_domain_list,
            parse_stix2_json,
        )
        from core.mvt_indicators_index import (
            MVT_INDICATORS_YAML_URL,
            fetch_stix_feeds_from_index,
        )

        self._emit_status("Network IoC update: fetching MVT indicators index…")
        headers = {
            "User-Agent": "PegasusDetector/1.0 (+https://github.com/mvt-project/mvt-indicators)"
        }
        pegasus_focus = os.environ.get("PEGASUS_DETECTOR_ALL_MVT_IOCS", "").lower() not in (
            "1",
            "true",
            "yes",
        )
        session = requests.Session()
        index_feeds, index_err = fetch_stix_feeds_from_index(
            session,
            headers,
            pegasus_android_focus=pegasus_focus,
            timeout=60,
        )

        urls: List[Tuple[IoCSource, str, Optional[str]]] = []
        if index_feeds:
            self._emit_status(
                f"Automatic index: {len(index_feeds)} STIX feed(s) "
                f"({'Pegasus/Android focus' if pegasus_focus else 'all campaigns'})."
            )
            self.feeds_last_ok[MVT_INDICATORS_YAML_URL] = datetime.utcnow().isoformat()
            for src, url, name in index_feeds:
                urls.append((src, url, name))
        else:
            self._emit_status(index_err or "Index empty — using fallback STIX URLs.")
            for src, url in self.IOC_STIX_FALLBACK_URLS:
                urls.append((src, url, None))

        for source, feed_list in self.IOC_SUPPLEMENTAL_FEEDS.items():
            for url in feed_list:
                urls.append((source, url, None))

        seen_url: Set[str] = set()
        deduped: List[Tuple[IoCSource, str, Optional[str]]] = []
        for src, url, label in urls:
            if url in seen_url:
                continue
            seen_url.add(url)
            deduped.append((src, url, label))
        urls = deduped

        total = len(urls)
        if total == 0:
            return False

        new_total = 0
        any_ok = False

        for idx, (src_enum, url, feed_label) in enumerate(urls):
            pct = int((idx / max(total, 1)) * 100)
            self._emit_progress(pct, f"Fetching feed {idx + 1}/{total}...")

            try:
                r = session.get(url, timeout=90, headers=headers)
                r.raise_for_status()
                text = r.text
            except Exception as e:
                self._emit_error(f"Feed failed ({url}): {e}")
                continue

            fmt = guess_format_from_url(url)
            source_key = src_enum.name
            default_camp = (feed_label or "")[:180] if feed_label else ""
            if not default_camp:
                default_camp = "Citizen Lab" if src_enum == IoCSource.CITIZEN_LAB else "Pegasus"

            entries: List[Dict[str, Any]] = []
            if fmt == "stix2":
                entries = parse_stix2_json(text, source_key, default_campaign=default_camp)
            elif fmt == "csv":
                entries = parse_citizenlab_csv(text, source_key, default_campaign=default_camp)
            else:
                entries = parse_domain_list(text, source_key, campaign=default_camp)

            for e in entries:
                e["source"] = source_key

            added = self.merge_feed_entries(entries)
            new_total += added
            any_ok = True
            self.feeds_last_ok[url] = datetime.utcnow().isoformat()
            self._emit_status(f"Parsed {url.split('/')[-1]}: +{added} new IoCs (this feed).")

        self._emit_progress(100, "IoC update complete.")

        if any_ok and new_total > 0:
            self.ioc_database_version += 1
            self._save_cache()
            self._emit_status(
                f"Network update complete. Added {new_total} new IoCs. "
                f"Database version is now {self.ioc_database_version}."
            )
            return True

        if any_ok:
            self._save_cache()
            self._emit_status("Network update complete. No new IoCs (already up to date).")
            return True

        self._emit_status("Network update finished with errors — using existing IoC set.")
        return False

    def get_stats(self) -> Dict[str, int]:
        """Return counts per IoC type."""
        stats = {}
        for t in IoCType:
            stats[t.value] = sum(1 for i in self.iocs if i.ioc_type == t)
        stats["total"] = len(self.iocs)
        return stats

    def get_last_updated(self) -> Optional[str]:
        if not os.path.exists(self.cache_file):
            return None
        try:
            with open(self.cache_file) as f:
                data = json.load(f)
            return data.get("updated")
        except Exception:
            return None

    # ─── Lookup / Matching ───────────────────────────────────────────────────

    def check_domain(self, domain: str) -> Optional[IoC]:
        """Check if a domain matches any known Pegasus IoC."""
        domain = domain.lower().strip()
        for ioc in self.iocs:
            if ioc.ioc_type == IoCType.DOMAIN:
                if domain == ioc.value.lower() or domain.endswith("." + ioc.value.lower()):
                    return ioc
        return None

    def check_ip(self, ip: str) -> Optional[IoC]:
        return next(
            (i for i in self.iocs if i.ioc_type == IoCType.IP_ADDRESS and i.value.lower() == ip.lower()),
            None
        )

    def check_process(self, process_name: str) -> Optional[IoC]:
        return next(
            (i for i in self.iocs if i.ioc_type == IoCType.PROCESS_NAME
             and i.value.lower() in process_name.lower()),
            None
        )

    def check_package(self, package_name: str) -> Optional[IoC]:
        return next(
            (i for i in self.iocs if i.ioc_type == IoCType.PACKAGE_NAME
             and i.value.lower() == package_name.lower()),
            None
        )

    def check_filepath(self, path: str) -> Optional[IoC]:
        return next(
            (i for i in self.iocs if i.ioc_type == IoCType.FILE_PATH
             and i.value.lower() in path.lower()),
            None
        )

    def check_hash(self, hash_value: str) -> Optional[IoC]:
        h = hash_value.lower()
        return next(
            (i for i in self.iocs if i.ioc_type in
             (IoCType.FILE_HASH_MD5, IoCType.FILE_HASH_SHA256, IoCType.CERTIFICATE_HASH)
             and i.value.lower() == h),
            None
        )

    # ─── Callbacks ───────────────────────────────────────────────────────────

    def _emit_status(self, msg: str):
        if self.on_status:
            self.on_status(msg)

    def _emit_progress(self, pct: int, msg: str):
        if self.on_progress:
            self.on_progress(pct, msg)

    def _emit_error(self, err: str):
        if self.on_error:
            self.on_error(err)
