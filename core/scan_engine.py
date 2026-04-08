"""
Scan Engine — Orchestrates all forensic checks against a connected Android device.
Coordinates ADB data collection, IoC matching, and result aggregation.
"""

import logging
import os
import shutil
import tempfile
import threading
from typing import List, Optional, Dict, Any, Callable, Set, Type, Tuple
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime

from core.adb_manager import ADBManager, AndroidDevice
from core.ioc_engine import IoCEngine, IoC

logger = logging.getLogger(__name__)

# ─── AOSP system daemons (allowlist for PPID=1 + system/root) ───────────────
#
# Names match the binary / AOSP component as shipped on generic devices.
# Extend KNOWN_SAFE_DAEMONS (frozenset) for new false positives without changing
# detection logic below.
#
# Reference paths in AOSP tree (https://cs.android.com/):
#   gatekeeperd      — system/core/gatekeeperd/ (lock / credential verification, TEE)
#   installd         — frameworks/native/cmds/installd/
#   vold             — system/vold/
#   surfaceflinger   — frameworks/native/services/surfaceflinger/
#   servicemanager   — frameworks/native/cmds/servicemanager/
#   hwservicemanager — system/hwservicemanager/
#   logd             — system/logging/logd/
#   lmkd             — system/memory/lmkd/
#   adbd             — packages/modules/adb/
#   debuggerd        — system/core/debuggerd/
#   ueventd          — system/core/init/
#   keystore*        — system/security/keystore2/, system/security/keystore/
#   netd             — system/netd/server/
#   zygote*          — frameworks/base/core/jni/com_android_internal_os_Zygote.cpp
#   cameraserver     — frameworks/av/services/camera/
#   audioserver      — frameworks/av/media/audioserver/
#   mediaserver      — frameworks/av/media/mediaserver/
#   incidentd        — frameworks/base/cmds/incidentd/
#   statsd           — frameworks/base/cmds/statsd/
#   tombstoned       — system/core/debuggerd/tombstoned/
#   traced*          — external/perfetto/
#   gpuservice       — frameworks/native/services/gpuservice/
#   storaged         — os/storaged/
#   wificond         — system/connectivity/wificond/
#   credstore        — system/security/credential-storage/
#   apexd            — system/apex/
#   mdnsd            — external/mdnsresponder/
#   drmserver        — frameworks/av/drm/drmserver/
#   perfetto         — external/perfetto/
#   healthd          — system/core/healthd/ (legacy; devices may still show name)
#   thermalserviced  — hardware/interfaces/thermal/
#
KNOWN_SAFE_DAEMONS = frozenset({
    "gatekeeperd",
    "installd",
    "vold",
    "surfaceflinger",
    "servicemanager",
    "hwservicemanager",
    "logd",
    "healthd",
    "lmkd",
    "adbd",
    "debuggerd",
    "ueventd",
    "keystore",
    "keystore2",
    "netd",
    "zygote",
    "zygote64",
    "cameraserver",
    "audioserver",
    "mediaserver",
    "incidentd",
    "statsd",
    "tombstoned",
    "traced",
    "traced_probes",
    "gpuservice",
    "storaged",
    "thermalserviced",
    "wificond",
    "credstore",
    "apexd",
    "mdnsd",
    "drmserver",
    "perfetto",
})


def _proc_field_int(proc: Dict[str, str], key: str) -> int:
    try:
        raw = (proc.get(key) or "").strip()
        if not raw:
            return -1
        return int(raw.split()[0], 10)
    except (ValueError, TypeError):
        return -1


def _process_basename(name: str) -> str:
    """First token, basename only (handles '/system/bin/gatekeeperd')."""
    if not name:
        return ""
    token = name.split(None, 1)[0].strip()
    return token.rsplit("/", 1)[-1]


def _is_kernel_thread_proc(proc: Dict[str, str], proc_name: str) -> bool:
    """Kernel worker: [name], parent kthreadd (PPID 2), no userspace VSZ/RSS."""
    if len(proc_name) < 2 or not proc_name.startswith("[") or not proc_name.endswith("]"):
        return False
    if _proc_field_int(proc, "PPID") != 2:
        return False
    if _proc_field_int(proc, "VSZ") != 0:
        return False
    if _proc_field_int(proc, "RSS") != 0:
        return False
    return True


def _is_allowlisted_aosp_daemon(proc: Dict[str, str], basename: str) -> bool:
    if _proc_field_int(proc, "PPID") != 1:
        return False
    user = (proc.get("USER") or proc.get("UID") or "").strip()
    if user not in ("system", "root"):
        return False
    return basename in KNOWN_SAFE_DAEMONS


@dataclass
class ScanOptions:
    """Per-run scan configuration from the UI."""
    enabled_modules: Optional[Set[str]] = None  # None = all registered modules
    backup_ab_path: Optional[str] = None        # Local path to Android Backup .ab file


class ScanStatus(Enum):
    IDLE = "idle"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    ERROR = "error"


class SeverityLevel(Enum):
    CRITICAL = "CRITICAL"     # Strong Pegasus indicators
    HIGH = "HIGH"             # Suspicious — likely malicious
    MEDIUM = "MEDIUM"         # Anomalous — warrants investigation
    LOW = "LOW"               # Informational / minor anomaly
    INFO = "INFO"             # Clean / no concern


@dataclass
class Finding:
    """A single forensic finding from a scan check."""
    check_name: str
    severity: SeverityLevel
    title: str
    detail: str
    evidence: str = ""            # Raw evidence (command output, matched value, etc.)
    ioc_match: Optional[IoC] = None
    confidence: float = 1.0       # 0.0–1.0
    recommendation: str = ""
    # If set, finding is recorded for audit but omitted from live alerts / IoC-style output.
    review_status: Optional[str] = None  # e.g. "kernel_thread", "aosp_daemon"
    exclude_from_verdict_floor: bool = False  # If True, ignored for "LOW RISK" floor only
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class ScanResult:
    """Complete result of a device scan."""
    device: AndroidDevice
    scan_id: str
    started_at: str
    completed_at: str = ""
    status: ScanStatus = ScanStatus.IDLE
    findings: List[Finding] = field(default_factory=list)
    checks_run: List[str] = field(default_factory=list)
    checks_failed: List[str] = field(default_factory=list)
    raw_data: Dict[str, Any] = field(default_factory=dict)  # Full raw output per check
    scan_options: Optional[ScanOptions] = None

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == SeverityLevel.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == SeverityLevel.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == SeverityLevel.MEDIUM)

    @property
    def overall_verdict(self) -> str:
        if self.status == ScanStatus.ERROR:
            return "SCAN FAILED"
        if self.status == ScanStatus.CANCELLED:
            return "SCAN CANCELLED"
        if self.critical_count > 0:
            return "LIKELY COMPROMISED"
        elif self.high_count > 0:
            return "SUSPICIOUS"
        elif self.medium_count > 0:
            return "ANOMALIES DETECTED"
        elif any(not f.exclude_from_verdict_floor for f in self.findings):
            return "LOW RISK"
        else:
            return "NO INDICATORS FOUND"

    @property
    def verdict_severity(self) -> SeverityLevel:
        if self.status == ScanStatus.ERROR:
            return SeverityLevel.MEDIUM
        if self.status == ScanStatus.CANCELLED:
            return SeverityLevel.LOW
        if self.critical_count > 0:
            return SeverityLevel.CRITICAL
        elif self.high_count > 0:
            return SeverityLevel.HIGH
        elif self.medium_count > 0:
            return SeverityLevel.MEDIUM
        return SeverityLevel.INFO


# ─── Individual Scan Checks ──────────────────────────────────────────────────

class ScanCheck:
    """Base class for all forensic checks."""
    name = "Base Check"
    description = "Abstract check"

    def __init__(self, adb: ADBManager, ioc: IoCEngine):
        self.adb = adb
        self.ioc = ioc

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        """Execute the check and return findings. Override in subclasses."""
        raise NotImplementedError

    def _finding(
        self, severity: SeverityLevel, title: str, detail: str,
        evidence: str = "", ioc_match: Optional[IoC] = None,
        confidence: float = 1.0, recommendation: str = "",
        review_status: Optional[str] = None,
        exclude_from_verdict_floor: Optional[bool] = None,
    ) -> Finding:
        ex = (
            exclude_from_verdict_floor
            if exclude_from_verdict_floor is not None
            else (review_status is not None)
        )
        return Finding(
            check_name=self.name,
            severity=severity,
            title=title,
            detail=detail,
            evidence=evidence,
            ioc_match=ioc_match,
            confidence=confidence,
            recommendation=recommendation,
            review_status=review_status,
            exclude_from_verdict_floor=ex,
        )


class PackageScanCheck(ScanCheck):
    name = "Installed Packages"
    description = "Scan all installed APKs against known Pegasus package names"

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        packages = self.adb.list_packages(device.serial)
        result.raw_data["packages"] = packages
        result.checks_run.append(self.name)

        if not packages:
            findings.append(self._finding(
                SeverityLevel.INFO, "Package list unavailable",
                "Could not retrieve installed packages. Check USB debugging permissions.",
            ))
            return findings

        for pkg in packages:
            match = self.ioc.check_package(pkg)
            if match:
                findings.append(self._finding(
                    SeverityLevel.CRITICAL,
                    f"Malicious package detected: {pkg}",
                    f"Package name matches known Pegasus indicator from {match.source.value}.",
                    evidence=pkg,
                    ioc_match=match,
                    confidence=match.confidence,
                    recommendation="Immediately power off device. Seek professional forensic analysis."
                ))

        if not findings:
            findings.append(self._finding(
                SeverityLevel.INFO,
                f"No malicious packages found ({len(packages)} packages scanned)",
                "All installed package names are clean against known IoC database.",
            ))

        return findings


class ProcessScanCheck(ScanCheck):
    name = "Running Processes"
    description = "Check active processes against known Pegasus process signatures"

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        processes = self.adb.list_running_processes(device.serial)
        result.raw_data["processes"] = processes
        result.checks_run.append(self.name)

        if not processes:
            findings.append(self._finding(
                SeverityLevel.INFO, "Process list unavailable",
                "Could not retrieve running processes.",
            ))
            return findings

        for proc in processes:
            proc_name = (proc.get("NAME") or proc.get("CMD") or "").strip()
            if not proc_name:
                continue

            # 1) Kernel threads (cheapest): never IoC-matched, not alerted live.
            if _is_kernel_thread_proc(proc, proc_name):
                logger.info(
                    "Skipped kernel thread: %s (PPID=2, VSZ=0)",
                    proc_name,
                )
                findings.append(self._finding(
                    SeverityLevel.INFO,
                    f"Reviewed safe: {proc_name}",
                    "Kernel thread (name in [brackets], PPID=2 kthreadd, VSZ/RSS=0). "
                    "Skipped IoC matching.",
                    evidence=str(proc),
                    review_status="kernel_thread",
                    exclude_from_verdict_floor=True,
                ))
                continue

            base = _process_basename(proc_name)

            # 2) Known AOSP init children (PPID=1, system/root).
            if _is_allowlisted_aosp_daemon(proc, base):
                user = (proc.get("USER") or proc.get("UID") or "").strip()
                logger.info(
                    "Allowlisted: %s (AOSP system daemon, PPID=1, USER=%s)",
                    base,
                    user,
                )
                findings.append(self._finding(
                    SeverityLevel.INFO,
                    f"Allowlisted: {base}",
                    f"AOSP system daemon (PPID=1, USER={user}). Not evaluated against IoC signatures.",
                    evidence=str(proc),
                    review_status="aosp_daemon",
                    exclude_from_verdict_floor=True,
                ))
                continue

            match = self.ioc.check_process(proc_name)
            if match:
                findings.append(self._finding(
                    SeverityLevel.CRITICAL,
                    f"Suspicious process: {proc_name}",
                    f"Process name matches known Pegasus signature from {match.source.value}. "
                    f"Campaign: {match.campaign}",
                    evidence=str(proc),
                    ioc_match=match,
                    confidence=match.confidence,
                    recommendation="Capture full process list before powering off. Contact forensic expert."
                ))

        if not any(f.severity == SeverityLevel.CRITICAL for f in findings):
            findings.append(self._finding(
                SeverityLevel.INFO,
                f"No suspicious processes found ({len(processes)} processes checked)",
                "All running processes are clean against known IoC database "
                "(after kernel-thread and AOSP-daemon allowlisting).",
            ))

        return findings


class NetworkScanCheck(ScanCheck):
    name = "Network Connections"
    description = "Detect active connections to known Pegasus C2 infrastructure"

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        net_data = self.adb.get_network_connections(device.serial)
        dns_data = self.adb.get_dns_cache(device.serial)
        result.raw_data["network"] = net_data
        result.raw_data["dns"] = dns_data
        result.checks_run.append(self.name)

        if not net_data:
            findings.append(self._finding(
                SeverityLevel.INFO, "Network data unavailable",
                "Could not read /proc/net/tcp. Root access may be required for full analysis.",
            ))
            return findings

        # Parse /proc/net/tcp format (hex IP:port)
        suspicious_ips = []
        for line in net_data.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0].isdigit():
                try:
                    remote_hex = parts[2]
                    ip_hex, port_hex = remote_hex.split(":")
                    # Convert hex to IP (little-endian)
                    ip_bytes = bytes.fromhex(ip_hex)
                    ip_str = ".".join(str(b) for b in reversed(ip_bytes))
                    match = self.ioc.check_ip(ip_str)
                    if match:
                        findings.append(self._finding(
                            SeverityLevel.CRITICAL,
                            f"Active connection to Pegasus C2: {ip_str}",
                            f"Device has an active network connection to known C2 infrastructure. "
                            f"Source: {match.source.value}, Campaign: {match.campaign}",
                            evidence=line,
                            ioc_match=match,
                            confidence=0.95,
                            recommendation="Disconnect from network immediately. Do not use device."
                        ))
                except Exception:
                    continue

        # Check DNS cache for malicious domains
        if dns_data:
            for line in dns_data.splitlines():
                for token in line.split():
                    match = self.ioc.check_domain(token)
                    if match:
                        findings.append(self._finding(
                            SeverityLevel.HIGH,
                            f"Malicious domain in DNS cache: {token}",
                            f"Device DNS cache contains known Pegasus domain. "
                            f"Source: {match.source.value}, Campaign: {match.campaign}",
                            evidence=line,
                            ioc_match=match,
                            confidence=0.85,
                            recommendation="Device has communicated with Pegasus infrastructure."
                        ))

        if not findings:
            findings.append(self._finding(
                SeverityLevel.INFO,
                "No suspicious network connections detected",
                "No active connections or DNS cache entries match known Pegasus C2 infrastructure.",
            ))

        return findings


class FileSystemScanCheck(ScanCheck):
    name = "Filesystem Artifacts"
    description = "Search for known Pegasus files, directories, and hidden artifacts"

    SCAN_PATHS = [
        "/data/local/tmp",
        "/data/misc",
        "/data/data/com.android.systemui",
        "/system/etc/wifi",
        "/sdcard",
        "/cache",
        "/data/tombstones",
    ]

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        result.checks_run.append(self.name)

        for scan_path in self.SCAN_PATHS:
            ls_output = self.adb.run_shell(
                device.serial,
                f"ls -la {scan_path} 2>/dev/null"
            )
            if not ls_output:
                continue

            result.raw_data[f"fs_{scan_path}"] = ls_output

            for line in ls_output.splitlines():
                if not line.strip():
                    continue
                # Extract filename from ls -la output
                parts = line.split()
                if len(parts) >= 9:
                    filename = " ".join(parts[8:])
                    full_path = f"{scan_path}/{filename}"
                    match = self.ioc.check_filepath(full_path)
                    if match:
                        findings.append(self._finding(
                            SeverityLevel.HIGH,
                            f"Suspicious file: {full_path}",
                            f"File path matches known Pegasus artifact from {match.source.value}. "
                            f"Campaign: {match.campaign}",
                            evidence=line,
                            ioc_match=match,
                            confidence=match.confidence,
                            recommendation="Do not delete — preserve for forensic analysis."
                        ))

        # Check for hidden directories (starting with .)
        hidden_check = self.adb.run_shell(
            device.serial,
            "find /data/local/tmp /sdcard -name '.*' -maxdepth 3 2>/dev/null"
        )
        if hidden_check:
            hidden_files = [l.strip() for l in hidden_check.splitlines() if l.strip()]
            if hidden_files:
                findings.append(self._finding(
                    SeverityLevel.MEDIUM,
                    f"Hidden files/directories found ({len(hidden_files)})",
                    "Presence of hidden files in common Pegasus drop locations. "
                    "Manual review recommended.",
                    evidence="\n".join(hidden_files[:20]),
                    confidence=0.4,
                    recommendation="Review these files manually or with forensic tools."
                ))

        if not any(f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH) for f in findings):
            findings.append(self._finding(
                SeverityLevel.INFO,
                "No known filesystem artifacts found",
                "Scanned common Pegasus drop locations — no matches against IoC database.",
            ))

        return findings


class LogcatScanCheck(ScanCheck):
    name = "Logcat Analysis"
    description = "Scan system logs for Pegasus-related process activity and anomalies"

    SUSPICIOUS_PATTERNS = [
        ("bpftp", "Known Pegasus logging identifier"),
        ("zygote_unlink", "Pegasus process injection artifact"),
        ("SmsReceiverService", "SMS exploitation indicator"),
        ("/data/local/tmp/", "Execution from temp directory"),
        ("chmod 777", "Permission escalation in logs"),
        ("su -c", "Root command execution"),
        ("fgTrap", "Pegasus agent identifier"),
        ("jumpstart", "Pegasus bootstrapper name"),
    ]

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        result.checks_run.append(self.name)

        logcat = self.adb.get_logcat(device.serial, lines=10000)
        if not logcat:
            findings.append(self._finding(
                SeverityLevel.INFO, "Logcat unavailable",
                "Could not retrieve system logs.",
            ))
            return findings

        result.raw_data["logcat"] = logcat[:50000]  # Cap stored size

        for pattern, description in self.SUSPICIOUS_PATTERNS:
            matches = [l for l in logcat.splitlines() if pattern.lower() in l.lower()]
            if matches:
                findings.append(self._finding(
                    SeverityLevel.HIGH,
                    f"Suspicious log pattern: '{pattern}'",
                    f"{description}. Found {len(matches)} matching log line(s).",
                    evidence="\n".join(matches[:5]),
                    confidence=0.7,
                    recommendation="Review full logcat. Pattern may indicate Pegasus activity."
                ))

        if not any(f.severity == SeverityLevel.HIGH for f in findings):
            findings.append(self._finding(
                SeverityLevel.INFO,
                "No suspicious log patterns found",
                f"Scanned {len(logcat.splitlines())} log lines against known Pegasus patterns.",
            ))

        return findings


class SystemAnomalyCheck(ScanCheck):
    name = "System Anomalies"
    description = "Detect unusual system state indicators consistent with Pegasus infection"

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        result.checks_run.append(self.name)

        # Check battery drain anomaly (high background CPU = possible spyware)
        battery = self.adb.run_shell(device.serial, "dumpsys battery")
        if battery:
            result.raw_data["battery"] = battery

        # Check for unexpected wake locks
        wakelocks = self.adb.run_shell(device.serial, "dumpsys power | grep -i wakelock")
        if wakelocks:
            result.raw_data["wakelocks"] = wakelocks

        # Check SELinux status (Pegasus disables it)
        selinux = self.adb.run_shell(device.serial, "getenforce")
        if selinux:
            selinux = selinux.strip()
            result.raw_data["selinux"] = selinux
            if selinux.lower() == "permissive":
                findings.append(self._finding(
                    SeverityLevel.HIGH,
                    "SELinux is PERMISSIVE",
                    "SELinux has been set to Permissive mode, which disables mandatory access controls. "
                    "Pegasus and other rootkits commonly do this after exploitation.",
                    evidence=f"getenforce: {selinux}",
                    confidence=0.6,
                    recommendation="SELinux should be Enforcing. Permissive mode is a strong rootkit indicator."
                ))
            elif selinux.lower() == "disabled":
                findings.append(self._finding(
                    SeverityLevel.CRITICAL,
                    "SELinux is DISABLED",
                    "SELinux is completely disabled. This is a strong indicator of a rooted/compromised device. "
                    "Pegasus disables SELinux to maintain persistence.",
                    evidence=f"getenforce: {selinux}",
                    confidence=0.75,
                    recommendation="Device should be treated as compromised and wiped."
                ))

        # Check for unexpected admin apps
        device_admin = self.adb.run_shell(
            device.serial,
            "dumpsys device_policy | grep -A2 'Admin:'"
        )
        if device_admin:
            result.raw_data["device_admin"] = device_admin

        # Root check
        if device.is_rooted:
            findings.append(self._finding(
                SeverityLevel.MEDIUM,
                "Device appears to be rooted",
                "A 'su' binary was found on the device. While legitimate on some custom ROMs, "
                "root access is required by Pegasus for persistence.",
                evidence="su binary present",
                confidence=0.3,
                recommendation="Verify root is intentional. Unintended root is a compromise indicator."
            ))

        if not any(f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH) for f in findings):
            findings.append(self._finding(
                SeverityLevel.INFO,
                "No system anomalies detected",
                "SELinux status normal. No unexpected system state changes detected.",
            ))

        return findings


class GraphiteParagonScanCheck(ScanCheck):
    """
    Paragon Graphite (non-Pegasus): log markers, WhatsApp context, defense notes.
    Published C2 IoCs are also matched by the generic network module when present in the IoC DB.
    """

    name = "Graphite / Paragon"
    description = "Paragon Graphite indicators (BIGPRETZEL logs, WhatsApp hygiene, blocking limits)"

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        from core.graphite_intel import (
            BLOCKING_REALITY,
            GRAPHITE_LOG_MARKERS,
        )

        findings: List[Finding] = []
        result.checks_run.append(self.name)

        logcat = self.adb.get_logcat(device.serial, lines=25000)
        saw_marker = False
        if logcat:
            result.raw_data["graphite_logcat_sample"] = logcat[:60000]
            for marker, description in GRAPHITE_LOG_MARKERS:
                m_upper = marker.upper()
                matches = [ln for ln in logcat.splitlines() if m_upper in ln.upper()]
                if matches:
                    saw_marker = True
                    hit = self._graphite_ioc_for_marker()
                    findings.append(self._finding(
                        SeverityLevel.CRITICAL,
                        f"Graphite-associated log marker: {marker}",
                        description,
                        evidence="\n".join(matches[:8]),
                        ioc_match=hit,
                        confidence=0.92,
                        recommendation="Preserve device for forensic analysis. Contact Citizen Lab–aligned experts or "
                        "Access Now Digital Security Helpline. Do not rely on this scan alone.",
                    ))
            if not saw_marker:
                findings.append(self._finding(
                    SeverityLevel.INFO,
                    "No Graphite log markers in sampled buffers",
                    "No BIGPRETZEL-style strings in the captured log window. Android logs rotate; absence does not exclude "
                    "Paragon Graphite or other mercenary spyware.",
                ))
        else:
            findings.append(self._finding(
                SeverityLevel.INFO,
                "Extended logcat unavailable for Graphite scan",
                "Could not read logs for BIGPRETZEL-style markers.",
            ))

        has_wa = self.adb.run_shell(device.serial, "pm path com.whatsapp 2>/dev/null")
        wa = None
        if has_wa and "package:" in has_wa:
            wa = self.adb.run_shell(device.serial, "dumpsys package com.whatsapp 2>/dev/null | head -120")
        if wa and "versionName" in wa:
            result.raw_data["whatsapp_dumpsys_head"] = wa[:8000]
            findings.append(self._finding(
                SeverityLevel.INFO,
                "WhatsApp present — Graphite Android context",
                "Public reporting describes Graphite delivery via WhatsApp (group + PDF, zero-click, since mitigated by "
                "WhatsApp). Keep WhatsApp and the OS fully updated; review unknown group invites.",
                evidence=wa[:1200],
                confidence=0.15,
                recommendation="If Meta/WhatsApp sent a spyware notification, treat it as high priority.",
            ))

        findings.append(self._finding(
            SeverityLevel.INFO,
            "Graphite vs Pegasus; blocking limits",
            f"{BLOCKING_REALITY} iOS zero-click for Graphite used iMessage/iCloud Links (CVE-2025-43200; patch iOS 18.3.1+). "
            "This tool targets Android via ADB.",
            confidence=0.1,
            recommendation="See Citizen Lab reports on Paragon Graphite for background.",
        ))

        return findings

    def _graphite_ioc_for_marker(self):
        """Attach a representative IoC for report export when log matches."""
        hit_ip = self.ioc.check_ip("46.183.184.91")
        if hit_ip:
            return hit_ip
        return None


class ApkHashScanCheck(ScanCheck):
    name = "APK Hash Analysis"
    description = "SHA-256 hash of user-installed APKs compared to known malicious hashes"
    MAX_PACKAGES = 200

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        result.checks_run.append(self.name)
        rows = self.adb.list_packages_with_paths(device.serial, third_party_only=True)
        result.raw_data["apk_hash_targets"] = len(rows)

        if not rows:
            findings.append(self._finding(
                SeverityLevel.INFO,
                "No user APK paths retrieved",
                "Could not list third-party packages or none installed.",
            ))
            return findings

        truncated = len(rows) > self.MAX_PACKAGES
        to_scan = rows[: self.MAX_PACKAGES]
        matched = 0

        for row in to_scan:
            pkg = row["package"]
            apk_path = row["path"]
            digest = self.adb.hash_remote_file_sha256(device.serial, apk_path)
            if not digest:
                continue
            key = f"apk_sha256:{pkg}"
            if key not in result.raw_data:
                result.raw_data[key] = digest
            hit = self.ioc.check_hash(digest)
            if hit:
                matched += 1
                findings.append(self._finding(
                    SeverityLevel.CRITICAL,
                    f"Malicious APK hash: {pkg}",
                    f"SHA-256 matches known Pegasus-related indicator from {hit.source.value}. "
                    f"Campaign: {hit.campaign}",
                    evidence=f"{apk_path}\nSHA-256: {digest}",
                    ioc_match=hit,
                    confidence=0.98,
                    recommendation="Quarantine device. Do not use. Seek professional forensics.",
                ))

        if truncated:
            findings.append(self._finding(
                SeverityLevel.INFO,
                f"APK hashing capped at {self.MAX_PACKAGES} packages",
                f"{len(rows)} user packages detected; only the first {self.MAX_PACKAGES} were hashed for performance.",
            ))

        if matched == 0:
            findings.append(self._finding(
                SeverityLevel.INFO,
                f"No malicious APK hashes ({len(to_scan)} packages hashed)",
                "SHA-256 of user-installed APKs did not match known hash IoCs.",
            ))

        return findings


class BugreportScanCheck(ScanCheck):
    name = "Bugreport Analysis"
    description = "Generate ADB bugreport archive and scan text payloads for IoC matches"

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        result.checks_run.append(self.name)
        work = tempfile.mkdtemp(prefix="pd_bugreport_")
        result.raw_data["bugreport_workdir"] = work
        try:
            zip_path = self.adb.get_bugreport(device.serial, work)
            if not zip_path:
                findings.append(self._finding(
                    SeverityLevel.INFO,
                    "Bugreport not available",
                    "ADB did not produce a bugreport zip. Device policy or adb version may block capture.",
                ))
                return findings

            result.raw_data["bugreport_zip"] = zip_path
            from core.artifact_scan import scan_zip_for_iocs

            hits = scan_zip_for_iocs(zip_path, self.ioc, max_hits_total=100)
            if not hits:
                findings.append(self._finding(
                    SeverityLevel.INFO,
                    "Bugreport scan clean",
                    "No Pegasus IoC matches found in bugreport text payloads.",
                ))
                return findings

            max_findings = 30
            for member, snippet, hit_ioc in hits[:max_findings]:
                findings.append(self._finding(
                    SeverityLevel.HIGH,
                    f"IoC in bugreport: {hit_ioc.value}",
                    f"Matched {hit_ioc.ioc_type.value} from {hit_ioc.source.value} inside `{member}`.",
                    evidence=snippet,
                    ioc_match=hit_ioc,
                    confidence=min(0.9, hit_ioc.confidence),
                    recommendation="Preserve bugreport archive. Escalate to forensic analyst.",
                ))
            if len(hits) > max_findings:
                findings.append(self._finding(
                    SeverityLevel.INFO,
                    "Bugreport hits truncated",
                    f"Showing first {max_findings} IoC matches; {len(hits) - max_findings} additional raw hits omitted.",
                ))
        finally:
            shutil.rmtree(work, ignore_errors=True)

        return findings


class BackupArtifactScanCheck(ScanCheck):
    name = "Backup Extraction"
    description = "Extract unencrypted ADB backup (.ab) and deep-scan files for IoC matches"

    def run(self, device: AndroidDevice, result: ScanResult) -> List[Finding]:
        findings = []
        result.checks_run.append(self.name)
        opts = result.scan_options
        path = opts.backup_ab_path if opts else None

        if not path or not os.path.isfile(path):
            findings.append(self._finding(
                SeverityLevel.INFO,
                "Backup analysis skipped",
                "No local .ab file selected. Use Browse on the Scan page to attach an unencrypted backup.",
            ))
            return findings

        from core.backup_parser import parse_android_backup
        from core.artifact_scan import scan_directory_for_iocs

        tmp, msg = parse_android_backup(path)
        if not tmp:
            findings.append(self._finding(
                SeverityLevel.INFO,
                "Backup extraction failed",
                msg,
            ))
            return findings

        result.raw_data["backup_extract_msg"] = msg
        try:
            hits = scan_directory_for_iocs(tmp, self.ioc, max_files=500, max_hits_total=100)
            if not hits:
                findings.append(self._finding(
                    SeverityLevel.INFO,
                    "Backup deep scan clean",
                    "Extracted backup contents showed no Pegasus IoC matches in scanned text files.",
                ))
                return findings

            max_findings = 30
            for rel, snippet, hit_ioc in hits[:max_findings]:
                findings.append(self._finding(
                    SeverityLevel.HIGH,
                    f"IoC in backup: {hit_ioc.value}",
                    f"Matched {hit_ioc.ioc_type.value} from {hit_ioc.source.value} in `{rel}`.",
                    evidence=snippet,
                    ioc_match=hit_ioc,
                    confidence=min(0.85, hit_ioc.confidence),
                    recommendation="Preserve backup file. Do not restore onto a production device.",
                ))
            if len(hits) > max_findings:
                findings.append(self._finding(
                    SeverityLevel.INFO,
                    "Backup hits truncated",
                    f"Showing first {max_findings} IoC matches; {len(hits) - max_findings} additional raw hits omitted.",
                ))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

        return findings


# ─── Scan Engine Orchestrator ────────────────────────────────────────────────

class ScanEngine:
    """
    Orchestrates all scan checks, manages threading, and aggregates results.
    """

    # module_key → check class (order defines execution order)
    CHECK_MODULES: List[Tuple[str, Type[ScanCheck]]] = [
        ("packages", PackageScanCheck),
        ("processes", ProcessScanCheck),
        ("network", NetworkScanCheck),
        ("graphite", GraphiteParagonScanCheck),
        ("filesystem", FileSystemScanCheck),
        ("logcat", LogcatScanCheck),
        ("system", SystemAnomalyCheck),
        ("apk_hashes", ApkHashScanCheck),
        ("bugreport", BugreportScanCheck),
        ("backup", BackupArtifactScanCheck),
    ]

    def __init__(self, adb: ADBManager, ioc: IoCEngine):
        self.adb = adb
        self.ioc = ioc
        self.status = ScanStatus.IDLE
        self._cancel_event = threading.Event()
        self._scan_options: ScanOptions = ScanOptions()

        # Callbacks
        self.on_progress: Optional[Callable[[int, str], None]] = None   # (pct, message)
        self.on_finding: Optional[Callable[[Finding], None]] = None      # real-time finding
        self.on_complete: Optional[Callable[[ScanResult], None]] = None
        self.on_error: Optional[Callable[[str], None]] = None

    def start_scan(
        self,
        device: AndroidDevice,
        options: Optional[ScanOptions] = None,
    ) -> threading.Thread:
        """Start a scan in a background thread. Returns the thread."""
        self._cancel_event.clear()
        self._scan_options = options or ScanOptions()
        thread = threading.Thread(
            target=self._run_scan,
            args=(device,),
            daemon=True
        )
        thread.start()
        return thread

    def cancel(self):
        self._cancel_event.set()

    def _run_scan(self, device: AndroidDevice):
        import uuid
        self.status = ScanStatus.RUNNING
        scan_id = str(uuid.uuid4())[:8].upper()
        result = ScanResult(
            device=device,
            scan_id=scan_id,
            started_at=datetime.utcnow().isoformat(),
            status=ScanStatus.RUNNING,
            scan_options=self._scan_options,
        )

        checks_to_run: List[Tuple[str, Type[ScanCheck]]] = []
        enabled = self._scan_options.enabled_modules
        for key, cls in self.CHECK_MODULES:
            if enabled is not None and key not in enabled:
                continue
            checks_to_run.append((key, cls))

        total_checks = len(checks_to_run)
        if total_checks == 0:
            result.status = ScanStatus.ERROR
            self._emit_error("No scan modules selected.")
            result.completed_at = datetime.utcnow().isoformat()
            self.status = result.status
            if self.on_complete:
                self.on_complete(result)
            return

        try:
            for idx, (_key, CheckClass) in enumerate(checks_to_run):
                if self._cancel_event.is_set():
                    result.status = ScanStatus.CANCELLED
                    break

                check = CheckClass(self.adb, self.ioc)
                pct = int((idx / max(total_checks, 1)) * 100)
                self._emit_progress(pct, f"Running: {check.name}...")

                try:
                    findings = check.run(device, result)
                    for finding in findings:
                        result.findings.append(finding)
                        if self.on_finding and finding.review_status is None:
                            self.on_finding(finding)
                except Exception as e:
                    result.checks_failed.append(check.name)
                    self._emit_error(f"Check '{check.name}' failed: {e}")

            if result.status == ScanStatus.RUNNING:
                result.status = ScanStatus.COMPLETED

        except Exception as e:
            result.status = ScanStatus.ERROR
            self._emit_error(f"Scan failed: {e}")

        result.completed_at = datetime.utcnow().isoformat()
        self.status = result.status
        self._emit_progress(100, "Scan complete.")

        if self.on_complete:
            self.on_complete(result)

    def _emit_progress(self, pct: int, msg: str):
        if self.on_progress:
            self.on_progress(pct, msg)

    def _emit_error(self, err: str):
        if self.on_error:
            self.on_error(err)
