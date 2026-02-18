"""
Device Page — Lists connected Android devices and allows selection for scanning.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QScrollArea, QSizePolicy
)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer
from PyQt6.QtGui import QFont

from core.adb_manager import ADBManager, AndroidDevice, DeviceState


class DeviceCard(QFrame):
    selected = pyqtSignal(object)  # AndroidDevice

    def __init__(self, device: AndroidDevice):
        super().__init__()
        self.device = device
        self.setObjectName("deviceCard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(20)

        # Device icon placeholder
        icon = QLabel("📱")
        icon.setObjectName("deviceIcon")
        icon.setFixedWidth(40)
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)

        # Info section
        info_layout = QVBoxLayout()
        info_layout.setSpacing(4)

        name_lbl = QLabel(device.display_name)
        name_lbl.setObjectName("deviceName")

        details = f"Android {device.android_version}  ·  SDK {device.sdk_version}  ·  {device.build_id}"
        detail_lbl = QLabel(details)
        detail_lbl.setObjectName("deviceDetail")

        serial_lbl = QLabel(f"Serial: {device.serial}")
        serial_lbl.setObjectName("deviceSerial")

        info_layout.addWidget(name_lbl)
        info_layout.addWidget(detail_lbl)
        info_layout.addWidget(serial_lbl)

        # Status badge
        state_color = {
            DeviceState.ONLINE: "#00d4aa",
            DeviceState.UNAUTHORIZED: "#ffd700",
            DeviceState.OFFLINE: "#ff3b3b",
            DeviceState.DISCONNECTED: "#555577",
        }.get(device.state, "#555577")

        status_lbl = QLabel(device.status_label)
        status_lbl.setObjectName("deviceStatus")
        status_lbl.setStyleSheet(
            f"color: {state_color}; background: {state_color}22; "
            f"border: 1px solid {state_color}; border-radius: 4px; "
            f"padding: 2px 10px; font-size: 11px; font-weight: bold;"
        )

        # Root badge
        if device.is_rooted:
            root_lbl = QLabel("ROOTED")
            root_lbl.setObjectName("rootBadge")
            root_lbl.setStyleSheet(
                "color: #ff8c00; background: #ff8c0022; border: 1px solid #ff8c00; "
                "border-radius: 4px; padding: 2px 10px; font-size: 11px; font-weight: bold;"
            )
        else:
            root_lbl = None

        # Select button
        if device.state == DeviceState.ONLINE:
            select_btn = QPushButton("Select for Scan →")
            select_btn.setObjectName("selectDeviceBtn")
            select_btn.clicked.connect(lambda: self.selected.emit(device))
        else:
            select_btn = QPushButton(
                "Enable USB Debugging" if device.state == DeviceState.UNAUTHORIZED
                else "Unavailable"
            )
            select_btn.setObjectName("selectDeviceBtnDisabled")
            select_btn.setEnabled(False)

        badge_layout = QVBoxLayout()
        badge_layout.setSpacing(6)
        badge_layout.addWidget(status_lbl)
        if root_lbl:
            badge_layout.addWidget(root_lbl)
        badge_layout.addStretch()

        layout.addWidget(icon)
        layout.addLayout(info_layout)
        layout.addStretch()
        layout.addLayout(badge_layout)
        layout.addWidget(select_btn)


class DevicePage(QWidget):
    device_selected = pyqtSignal(object)  # AndroidDevice

    def __init__(self, adb: ADBManager):
        super().__init__()
        self.adb = adb
        self._build_ui()

        # Auto-refresh every 5 seconds
        self._timer = QTimer()
        self._timer.timeout.connect(self._auto_refresh)
        self._timer.start(5000)

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(48, 48, 48, 48)
        layout.setSpacing(0)

        # Header
        eyebrow = QLabel("STEP 1")
        eyebrow.setObjectName("pageEyebrow")
        title = QLabel("Connect Device")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Connect your Android device via USB and enable USB Debugging in Developer Options.\n"
            "The device will appear below once detected by ADB."
        )
        subtitle.setObjectName("pageSubtitle")
        subtitle.setWordWrap(True)

        layout.addWidget(eyebrow)
        layout.addWidget(title)
        layout.addSpacing(8)
        layout.addWidget(subtitle)
        layout.addSpacing(32)

        # Toolbar
        toolbar = QHBoxLayout()
        self._device_count_lbl = QLabel("No devices detected")
        self._device_count_lbl.setObjectName("deviceCount")

        refresh_btn = QPushButton("⟳  Refresh")
        refresh_btn.setObjectName("secondaryBtn")
        refresh_btn.clicked.connect(self._manual_refresh)

        toolbar.addWidget(self._device_count_lbl)
        toolbar.addStretch()
        toolbar.addWidget(refresh_btn)
        layout.addLayout(toolbar)
        layout.addSpacing(16)

        # Device list scroll area
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setObjectName("deviceScroll")
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self._list_container = QWidget()
        self._list_layout = QVBoxLayout(self._list_container)
        self._list_layout.setContentsMargins(0, 0, 0, 0)
        self._list_layout.setSpacing(10)
        self._list_layout.addStretch()

        self._scroll.setWidget(self._list_container)
        layout.addWidget(self._scroll)

        layout.addSpacing(24)

        # Instructions
        instructions = QFrame()
        instructions.setObjectName("instructionsFrame")
        inst_layout = QVBoxLayout(instructions)
        inst_layout.setContentsMargins(24, 20, 24, 20)
        inst_layout.setSpacing(8)

        inst_title = QLabel("HOW TO ENABLE USB DEBUGGING")
        inst_title.setObjectName("sectionLabel")
        inst_layout.addWidget(inst_title)

        steps = [
            "1. Go to Settings → About Phone",
            "2. Tap 'Build Number' 7 times to unlock Developer Options",
            "3. Go to Settings → Developer Options",
            "4. Enable 'USB Debugging'",
            "5. Connect via USB — tap 'Allow' on the device authorization prompt",
            "6. For deeper filesystem scanning, also enable 'Disable adb authorization timeout'",
        ]
        for step in steps:
            lbl = QLabel(step)
            lbl.setObjectName("instrStep")
            inst_layout.addWidget(lbl)

        layout.addWidget(instructions)

    def update_devices(self, devices):
        # Clear existing cards
        while self._list_layout.count() > 1:
            item = self._list_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        if not devices:
            empty = QLabel("No Android devices detected.\nMake sure USB debugging is enabled.")
            empty.setObjectName("emptyLabel")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self._list_layout.insertWidget(0, empty)
            self._device_count_lbl.setText("No devices detected")
        else:
            for device in devices:
                card = DeviceCard(device)
                card.selected.connect(self.device_selected.emit)
                self._list_layout.insertWidget(self._list_layout.count() - 1, card)
            n = len(devices)
            self._device_count_lbl.setText(
                f"{n} device{'s' if n != 1 else ''} detected"
            )

    def _manual_refresh(self):
        devices = self.adb.refresh_devices()
        self.update_devices(devices)

    def _auto_refresh(self):
        devices = self.adb.refresh_devices()
        self.update_devices(devices)
