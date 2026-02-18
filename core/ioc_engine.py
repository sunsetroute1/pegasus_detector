"""
IoC Engine — Manages Indicators of Compromise for Pegasus spyware.
Fetches, caches, and provides lookup against Amnesty Tech and Citizen Lab IoC feeds.
"""

import json
import os
import hashlib
import time
from typing import Dict, List, Optional, Set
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

    # Public IoC feed URLs (Amnesty Tech MVT IoCs GitHub)
    IOC_FEEDS = {
        IoCSource.AMNESTY_TECH: [
            "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators/pegasus.stix2",
            "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators/pegasus-domains.txt",
        ],
        IoCSource.CITIZEN_LAB: [
            # Citizen Lab publishes IoCs in research reports — curated list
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
        except Exception as e:
            self._emit_error(f"Cache load error: {e}")

    def _save_cache(self):
        """Persist IoC list to disk cache."""
        data = {
            "version": "1.0",
            "updated": datetime.utcnow().isoformat(),
            "count": len(self.iocs),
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

    def update_from_network(self) -> bool:
        """
        Fetch latest IoCs from remote feeds.
        STUB — requires network access. Will be implemented with requests library.
        """
        self._emit_status("Network IoC update: checking feeds...")
        # TODO: Implement with requests library
        # For each feed URL, fetch, parse (STIX2 / plain text / CSV), add new IoCs
        # Then call self._save_cache()
        self._emit_status("Network update STUB — not yet implemented. Using seed IoCs.")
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
