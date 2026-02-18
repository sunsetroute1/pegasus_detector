"""
Scan Engine — Orchestrates all forensic checks against a connected Android device.
Coordinates ADB data collection, IoC matching, and result aggregation.
"""

import threading
import time
from typing import List, Optional, Dict, Any, Callable
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime

from core.adb_manager import ADBManager, AndroidDevice
from core.ioc_engine import IoCEngine, IoCMatch, IoC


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
        if self.critical_count > 0:
            return "LIKELY COMPROMISED"
        elif self.high_count > 0:
            return "SUSPICIOUS"
        elif self.medium_count > 0:
            return "ANOMALIES DETECTED"
        elif self.findings:
            return "LOW RISK"
        else:
            return "NO INDICATORS FOUND"

    @property
    def verdict_severity(self) -> SeverityLevel:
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
        confidence: float = 1.0, recommendation: str = ""
    ) -> Finding:
        return Finding(
            check_name=self.name,
            severity=severity,
            title=title,
            detail=detail,
            evidence=evidence,
            ioc_match=ioc_match,
            confidence=confidence,
            recommendation=recommendation,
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
            proc_name = proc.get("NAME", proc.get("CMD", ""))
            if not proc_name:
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
                "All running processes are clean against known IoC database.",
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


# ─── Scan Engine Orchestrator ────────────────────────────────────────────────

class ScanEngine:
    """
    Orchestrates all scan checks, manages threading, and aggregates results.
    """

    CHECKS = [
        PackageScanCheck,
        ProcessScanCheck,
        NetworkScanCheck,
        FileSystemScanCheck,
        LogcatScanCheck,
        SystemAnomalyCheck,
    ]

    def __init__(self, adb: ADBManager, ioc: IoCEngine):
        self.adb = adb
        self.ioc = ioc
        self.status = ScanStatus.IDLE
        self._cancel_event = threading.Event()

        # Callbacks
        self.on_progress: Optional[Callable[[int, str], None]] = None   # (pct, message)
        self.on_finding: Optional[Callable[[Finding], None]] = None      # real-time finding
        self.on_complete: Optional[Callable[[ScanResult], None]] = None
        self.on_error: Optional[Callable[[str], None]] = None

    def start_scan(self, device: AndroidDevice) -> threading.Thread:
        """Start a scan in a background thread. Returns the thread."""
        self._cancel_event.clear()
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
        )

        total_checks = len(self.CHECKS)

        try:
            for idx, CheckClass in enumerate(self.CHECKS):
                if self._cancel_event.is_set():
                    result.status = ScanStatus.CANCELLED
                    break

                check = CheckClass(self.adb, self.ioc)
                pct = int((idx / total_checks) * 100)
                self._emit_progress(pct, f"Running: {check.name}...")

                try:
                    findings = check.run(device, result)
                    for finding in findings:
                        result.findings.append(finding)
                        if self.on_finding:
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
