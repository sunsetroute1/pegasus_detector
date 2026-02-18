"""
ADB Manager — Handles all ADB communication with connected Android devices.
Manages device detection, connection lifecycle, and raw ADB command execution.
"""

import subprocess
import os
import platform
import threading
from typing import Optional, List, Dict
from dataclasses import dataclass, field
from enum import Enum


class DeviceState(Enum):
    DISCONNECTED = "disconnected"
    UNAUTHORIZED = "unauthorized"
    OFFLINE = "offline"
    ONLINE = "device"
    RECOVERY = "recovery"
    SIDELOAD = "sideload"


@dataclass
class AndroidDevice:
    serial: str
    state: DeviceState
    manufacturer: str = "Unknown"
    model: str = "Unknown"
    android_version: str = "Unknown"
    sdk_version: str = "Unknown"
    build_id: str = "Unknown"
    is_rooted: bool = False
    extra_props: Dict[str, str] = field(default_factory=dict)

    @property
    def display_name(self) -> str:
        if self.manufacturer != "Unknown" and self.model != "Unknown":
            return f"{self.manufacturer} {self.model}"
        return self.serial

    @property
    def status_label(self) -> str:
        return self.state.value.upper()


class ADBManager:
    """
    Manages ADB binary location, device detection, and command execution.
    Emits signals via callback hooks for UI integration.
    """

    def __init__(self):
        self.adb_path: Optional[str] = None
        self.connected_devices: List[AndroidDevice] = []
        self._lock = threading.Lock()

        # Callbacks (set by UI layer)
        self.on_device_found = None        # (device: AndroidDevice) -> None
        self.on_device_lost = None         # (serial: str) -> None
        self.on_status_change = None       # (message: str) -> None
        self.on_error = None               # (error: str) -> None

        self._find_adb()

    # ─── ADB Binary Discovery ────────────────────────────────────────────────

    def _find_adb(self) -> bool:
        """Locate ADB binary — checks bundled, PATH, and common install locations."""
        candidates = self._get_adb_candidates()
        for path in candidates:
            if self._test_adb(path):
                self.adb_path = path
                self._emit_status(f"ADB found: {path}")
                return True

        self._emit_error(
            "ADB not found. Please install Android Platform Tools or place adb.exe "
            "in the 'tools/' folder next to this application."
        )
        return False

    def _get_adb_candidates(self) -> List[str]:
        """Return ordered list of paths to check for adb binary."""
        candidates = []
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        # 1. Bundled alongside the app
        if platform.system() == "Windows":
            candidates.append(os.path.join(base_dir, "tools", "adb.exe"))
            candidates.append(os.path.join(base_dir, "platform-tools", "adb.exe"))
        else:
            candidates.append(os.path.join(base_dir, "tools", "adb"))
            candidates.append(os.path.join(base_dir, "platform-tools", "adb"))

        # 2. System PATH
        candidates.append("adb")

        # 3. Common install locations (Windows)
        if platform.system() == "Windows":
            local_app = os.environ.get("LOCALAPPDATA", "")
            candidates += [
                os.path.join(local_app, "Android", "Sdk", "platform-tools", "adb.exe"),
                r"C:\Program Files\Android\platform-tools\adb.exe",
                r"C:\Android\platform-tools\adb.exe",
            ]

        return candidates

    def _test_adb(self, path: str) -> bool:
        """Check if given path is a working ADB binary."""
        try:
            result = subprocess.run(
                [path, "version"],
                capture_output=True, text=True, timeout=5
            )
            return result.returncode == 0 and "Android Debug Bridge" in result.stdout
        except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
            return False

    # ─── Device Detection ────────────────────────────────────────────────────

    def refresh_devices(self) -> List[AndroidDevice]:
        """Query ADB for connected devices and populate device list."""
        if not self.adb_path:
            self._emit_error("ADB not available.")
            return []

        try:
            result = self._run_adb(["devices", "-l"], timeout=10)
            if result is None:
                return []

            devices = self._parse_device_list(result)
            self.connected_devices = devices

            for device in devices:
                self._populate_device_info(device)

            return devices

        except Exception as e:
            self._emit_error(f"Failed to refresh devices: {e}")
            return []

    def _parse_device_list(self, output: str) -> List[AndroidDevice]:
        """Parse 'adb devices -l' output into AndroidDevice objects."""
        devices = []
        lines = output.strip().splitlines()

        for line in lines[1:]:  # Skip header
            line = line.strip()
            if not line:
                continue

            parts = line.split()
            if len(parts) < 2:
                continue

            serial = parts[0]
            state_str = parts[1]

            try:
                state = DeviceState(state_str)
            except ValueError:
                state = DeviceState.DISCONNECTED

            device = AndroidDevice(serial=serial, state=state)
            devices.append(device)

        return devices

    def _populate_device_info(self, device: AndroidDevice):
        """Fetch device properties to fill in manufacturer, model, Android version, etc."""
        if device.state != DeviceState.ONLINE:
            return

        props = {
            "manufacturer": "ro.product.manufacturer",
            "model": "ro.product.model",
            "android_version": "ro.build.version.release",
            "sdk_version": "ro.build.version.sdk",
            "build_id": "ro.build.id",
        }

        for attr, prop in props.items():
            value = self.get_prop(device.serial, prop)
            if value:
                setattr(device, attr, value)

        # Check for root (heuristic — su binary presence)
        device.is_rooted = self._check_root(device.serial)

    def get_prop(self, serial: str, prop: str) -> Optional[str]:
        """Run getprop on a device and return the value."""
        result = self._run_adb(["-s", serial, "shell", "getprop", prop])
        if result:
            return result.strip()
        return None

    def _check_root(self, serial: str) -> bool:
        """Heuristic check for root access."""
        result = self._run_adb(["-s", serial, "shell", "which su"], timeout=5)
        return bool(result and result.strip())

    # ─── ADB Command Execution ───────────────────────────────────────────────

    def _run_adb(self, args: List[str], timeout: int = 30) -> Optional[str]:
        """Execute an ADB command and return stdout, or None on failure."""
        if not self.adb_path:
            return None
        try:
            cmd = [self.adb_path] + args
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=timeout, encoding="utf-8", errors="replace"
            )
            if result.returncode != 0 and result.stderr:
                self._emit_status(f"ADB warning: {result.stderr.strip()}")
            return result.stdout
        except subprocess.TimeoutExpired:
            self._emit_error(f"ADB command timed out: {' '.join(args)}")
            return None
        except Exception as e:
            self._emit_error(f"ADB error: {e}")
            return None

    def run_shell(self, serial: str, command: str, timeout: int = 30) -> Optional[str]:
        """Run a shell command on the device."""
        return self._run_adb(["-s", serial, "shell", command], timeout=timeout)

    def pull_file(self, serial: str, remote_path: str, local_path: str) -> bool:
        """Pull a file from the device to local disk."""
        result = self._run_adb(["-s", serial, "pull", remote_path, local_path], timeout=60)
        return result is not None

    def get_bugreport(self, serial: str, output_dir: str) -> Optional[str]:
        """Generate a bugreport zip from the device."""
        # Stub — will be implemented in scan engine
        self._emit_status("Bugreport extraction: STUB (not yet implemented)")
        return None

    def get_logcat(self, serial: str, lines: int = 5000) -> Optional[str]:
        """Capture recent logcat output."""
        return self._run_adb(
            ["-s", serial, "logcat", "-d", "-t", str(lines)],
            timeout=60
        )

    def list_packages(self, serial: str) -> List[str]:
        """Return all installed package names."""
        result = self.run_shell(serial, "pm list packages -f")
        if not result:
            return []
        packages = []
        for line in result.splitlines():
            # Format: package:/data/app/com.example.app-xyz/base.apk=com.example.app
            if "=" in line:
                packages.append(line.split("=")[-1].strip())
        return packages

    def list_running_processes(self, serial: str) -> List[Dict[str, str]]:
        """Return running processes as list of dicts."""
        result = self.run_shell(serial, "ps -A")
        if not result:
            return []
        processes = []
        lines = result.strip().splitlines()
        headers = lines[0].split() if lines else []
        for line in lines[1:]:
            parts = line.split(None, len(headers) - 1)
            if len(parts) >= len(headers):
                proc = dict(zip(headers, parts))
                processes.append(proc)
        return processes

    def get_network_connections(self, serial: str) -> Optional[str]:
        """Get active network connections."""
        return self.run_shell(serial, "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null")

    def get_dns_cache(self, serial: str) -> Optional[str]:
        """Attempt to read DNS cache (may require root)."""
        return self.run_shell(serial, "getprop | grep dns")

    # ─── Callback Helpers ────────────────────────────────────────────────────

    def _emit_status(self, message: str):
        if self.on_status_change:
            self.on_status_change(message)

    def _emit_error(self, error: str):
        if self.on_error:
            self.on_error(error)

    def is_available(self) -> bool:
        return self.adb_path is not None
