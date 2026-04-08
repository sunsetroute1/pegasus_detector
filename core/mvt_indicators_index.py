"""
Load STIX2 feed URLs from the MVT project's indicators.yaml (automatic index).

See: https://github.com/mvt-project/mvt-indicators/blob/main/indicators.yaml
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.ioc_engine import IoCSource

MVT_INDICATORS_YAML_URL = (
    "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
)


def _sources_to_enum(sources: Any) -> IoCSource:
    blob = " ".join(str(s) for s in (sources or [])).lower()
    if "amnesty" in blob:
        return IoCSource.AMNESTY_TECH
    if "citizen lab" in blob:
        return IoCSource.CITIZEN_LAB
    if "lookout" in blob:
        return IoCSource.LOOKOUT
    if "google" in blob:
        return IoCSource.MANUAL
    if "microsoft" in blob:
        return IoCSource.MANUAL
    if "kaspersky" in blob:
        return IoCSource.MANUAL
    if "meta" in blob or "facebook" in blob:
        return IoCSource.MANUAL
    if "recorded future" in blob:
        return IoCSource.MANUAL
    if "rsf" in blob or "reporters without borders" in blob:
        return IoCSource.MANUAL
    return IoCSource.MANUAL


def should_include_indicator(name: str, path: str, pegasus_android_focus: bool) -> bool:
    """
    If pegasus_android_focus: only NSO Pegasus–related and Amnesty Android mercenary STIX.
    If False: include every .stix2 entry from the index (broader mercenary/spyware IoCs).
    """
    if not pegasus_android_focus:
        return True
    n = (name or "").lower()
    p = (path or "").lower()
    if "pegasus" in n or "pegasus" in p:
        return True
    if "android_campaign" in p or "2023-03-29_android" in p:
        return True
    return False


def parse_indicators_yaml(
    yaml_text: str,
    pegasus_android_focus: bool = True,
) -> List[Tuple[IoCSource, str, str]]:
    """
    Parse MVT indicators.yaml content.
    Returns list of (source_enum, raw_github_url, display_name).
    """
    try:
        import yaml
    except ImportError:
        raise ImportError("PyYAML is required for automatic feed discovery. pip install pyyaml")

    data = yaml.safe_load(yaml_text)
    if not isinstance(data, dict):
        return []

    out: List[Tuple[IoCSource, str, str]] = []
    seen_urls: set = set()

    for item in data.get("indicators") or []:
        if not isinstance(item, dict):
            continue
        if item.get("type") != "github":
            continue
        gh = item.get("github")
        if not isinstance(gh, dict):
            continue
        owner = gh.get("owner")
        repo = gh.get("repo")
        branch = gh.get("branch")
        path = gh.get("path")
        if not owner or not repo or not branch or not path:
            continue
        path_s = str(path)
        if not path_s.lower().endswith(".stix2"):
            continue

        name = str(item.get("name") or path_s)
        if not should_include_indicator(name, path_s, pegasus_android_focus):
            continue

        url = (
            f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path_s}"
        )
        if url in seen_urls:
            continue
        seen_urls.add(url)
        src = _sources_to_enum(item.get("sources"))
        out.append((src, url, name))

    return out


def fetch_stix_feeds_from_index(
    session: Any,
    headers: Dict[str, str],
    pegasus_android_focus: bool = True,
    timeout: int = 60,
) -> Tuple[List[Tuple[IoCSource, str, str]], Optional[str]]:
    """
    GET indicators.yaml and return (feeds, error). error is None on success.
    `session` must be requests-like (get(url, timeout=..., headers=...)).
    """
    try:
        r = session.get(MVT_INDICATORS_YAML_URL, timeout=timeout, headers=headers)
        r.raise_for_status()
        feeds = parse_indicators_yaml(r.text, pegasus_android_focus=pegasus_android_focus)
        if not feeds:
            return [], "Index parsed but no STIX feeds matched the current filter."
        return feeds, None
    except ImportError as e:
        return [], str(e)
    except Exception as e:
        return [], f"MVT indicators index failed: {e}"
