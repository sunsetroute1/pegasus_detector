"""
Paragon Graphite — publicly documented indicators and scan context.

Graphite is mercenary spyware sold by Paragon Solutions (Israel), distinct from NSO Pegasus.
Delivery has included:

- **iOS zero-click:** Malicious photo/video via **iCloud Link in iMessage**; Apple assigned
  **CVE-2025-43200** (mitigated in **iOS 18.3.1**). See Citizen Lab “Graphite Caught”.
- **Android zero-click:** Targets added to a **WhatsApp group** and sent a **PDF** processed
  automatically (WhatsApp mitigated; ~90 users notified). Forensic artifact **BIGPRETZEL**
  in device logs is associated with Graphite (Citizen Lab + WhatsApp).

References (verify independently):

- https://citizenlab.ca/research/first-forensic-confirmation-of-paragons-ios-mercenary-spyware-finds-journalists-targeted/
- https://citizenlab.ca/research/a-first-look-at-paragons-proliferating-spyware-operations/

Infrastructure is often **per-customer**; absence of a match does **not** prove a device is clean.
"""

from typing import Dict, List, Tuple

# Seed IoCs merged into IoCEngine (also used for attribution text).
GRAPHITE_SEED_IOCS: List[Dict] = [
    {
        "value": "46.183.184.91",
        "type": "ip",
        "campaign": "Paragon Graphite (Citizen Lab case, 2025)",
        "source": "CITIZEN_LAB",
    },
]

# Log substrings → description (case-insensitive match in logcat).
GRAPHITE_LOG_MARKERS: List[Tuple[str, str]] = [
    (
        "BIGPRETZEL",
        "Citizen Lab and WhatsApp associate this log marker with Paragon Graphite on Android. "
        "Logs are sporadic; absence does not rule out infection.",
    ),
]

BLOCKING_REALITY = (
    "This desktop app cannot block Graphite or other zero-click exploits. "
    "Keep the OS and WhatsApp updated, treat platform threat notifications seriously, "
    "and consider professional triage. On Android, a local VPN/firewall app (e.g. NetGuard-style) "
    "may block known bad IPs/domains but will not stop a novel zero-day; mercenary operators rotate infrastructure."
)
