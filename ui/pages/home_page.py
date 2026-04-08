"""
Home Page — Landing screen with quick status overview and action shortcuts.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QGridLayout
)
from functools import partial

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont

from core.adb_manager import ADBManager
from core.ioc_engine import IoCEngine


class StatCard(QFrame):
    def __init__(self, label: str, value: str, accent_color: str = "#7c5cfc"):
        super().__init__()
        self.setObjectName("statCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(4)

        self._value_lbl = QLabel(value)
        self._value_lbl.setObjectName("statValue")
        self._value_lbl.setStyleSheet(f"color: {accent_color};")

        self._label_lbl = QLabel(label)
        self._label_lbl.setObjectName("statLabel")

        layout.addWidget(self._value_lbl)
        layout.addWidget(self._label_lbl)

    def set_value(self, value: str):
        self._value_lbl.setText(value)


class QuickActionButton(QFrame):
    clicked = pyqtSignal()

    def __init__(self, icon: str, title: str, description: str):
        super().__init__()
        self.setObjectName("quickAction")
        self.setFixedHeight(72)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 0, 20, 0)
        layout.setSpacing(16)

        icon_lbl = QLabel(icon)
        icon_lbl.setObjectName("qaIcon")
        icon_lbl.setFixedWidth(32)
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        text_layout = QVBoxLayout()
        text_layout.setSpacing(2)
        title_lbl = QLabel(title)
        title_lbl.setObjectName("qaTitle")
        desc_lbl = QLabel(description)
        desc_lbl.setObjectName("qaDesc")
        text_layout.addWidget(title_lbl)
        text_layout.addWidget(desc_lbl)

        arrow = QLabel("›")
        arrow.setObjectName("qaArrow")

        layout.addWidget(icon_lbl)
        layout.addLayout(text_layout)
        layout.addStretch()
        layout.addWidget(arrow)

    def mousePressEvent(self, event):
        self.clicked.emit()
        super().mousePressEvent(event)


class HomePage(QWidget):
    navigate_to = pyqtSignal(str)

    def __init__(self, adb: ADBManager, ioc: IoCEngine):
        super().__init__()
        self.adb = adb
        self.ioc = ioc
        self._build_ui()
        self._refresh_stats()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(48, 48, 48, 48)
        layout.setSpacing(0)

        # Header
        header_layout = QVBoxLayout()
        header_layout.setSpacing(8)

        eyebrow = QLabel("FORENSIC ANALYSIS TOOL")
        eyebrow.setObjectName("pageEyebrow")

        title = QLabel("Pegasus Detector")
        title.setObjectName("pageTitle")

        subtitle = QLabel(
            "ADB-based Android forensic tool for detecting Pegasus spyware indicators.\n"
            "Connect your device via USB, run a scan, and review findings against known IoC databases."
        )
        subtitle.setObjectName("pageSubtitle")
        subtitle.setWordWrap(True)

        header_layout.addWidget(eyebrow)
        header_layout.addWidget(title)
        header_layout.addSpacing(8)
        header_layout.addWidget(subtitle)
        layout.addLayout(header_layout)
        layout.addSpacing(40)

        # Stats row
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(16)

        self._card_devices = StatCard("Connected Devices", "—", "#00d4aa")
        self._card_iocs = StatCard("IoC Indicators", "—", "#7c5cfc")
        self._card_scans = StatCard("Scans This Session", "0", "#ff8c00")
        self._card_status = StatCard("ADB Status", "Checking...", "#ffd700")

        for card in [self._card_devices, self._card_iocs, self._card_scans, self._card_status]:
            stats_layout.addWidget(card)

        layout.addLayout(stats_layout)
        layout.addSpacing(40)

        # Quick actions
        actions_label = QLabel("QUICK ACTIONS")
        actions_label.setObjectName("sectionLabel")
        layout.addWidget(actions_label)
        layout.addSpacing(12)

        actions = [
            ("◉", "Connect a Device", "Detect and select an Android device via ADB", "device"),
            ("⬡", "Run Full Scan", "Execute all forensic checks on connected device", "scan"),
            ("⚑", "Manage IoC Database", "View, update and manage Pegasus indicators", "ioc"),
            ("▦", "View Last Results", "Review the most recent scan findings", "results"),
        ]

        for icon, title, desc, page in actions:
            btn = QuickActionButton(icon, title, desc)
            # clicked is pyqtSignal() — no bool arg; do not use (checked, p=page) like QPushButton.
            btn.clicked.connect(partial(self.navigate_to.emit, page))
            layout.addWidget(btn)
            layout.addSpacing(8)

        layout.addStretch()

        # Warning banner
        warn = QFrame()
        warn.setObjectName("warningBanner")
        warn_layout = QHBoxLayout(warn)
        warn_layout.setContentsMargins(20, 12, 20, 12)
        warn_icon = QLabel("⚠")
        warn_icon.setObjectName("warnIcon")
        warn_text = QLabel(
            "A clean scan result does NOT guarantee no infection. Pegasus evolves continuously. "
            "This tool detects known indicators only. Always consult a professional forensic analyst for high-risk cases."
        )
        warn_text.setObjectName("warnText")
        warn_text.setWordWrap(True)
        warn_layout.addWidget(warn_icon)
        warn_layout.addWidget(warn_text)
        layout.addWidget(warn)

    def _refresh_stats(self):
        # IoC count
        stats = self.ioc.get_stats()
        self._card_iocs.set_value(str(stats.get("total", 0)))

        # ADB status
        if self.adb.is_available():
            self._card_status.set_value("READY")
            self._card_status._value_lbl.setStyleSheet("color: #00d4aa;")
        else:
            self._card_status.set_value("NOT FOUND")
            self._card_status._value_lbl.setStyleSheet("color: #ff3b3b;")

    def update_device_count(self, count: int):
        self._card_devices.set_value(str(count) if count > 0 else "None")
