"""
Scan Page — Scan configuration, progress tracking, and live findings feed.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QProgressBar, QScrollArea,
    QCheckBox, QSizePolicy, QTextEdit, QLineEdit,
    QFileDialog, QMessageBox,
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread, pyqtSlot, QMetaObject, Q_ARG
from PyQt6.QtGui import QFont, QColor

from core.adb_manager import ADBManager, AndroidDevice
from core.ioc_engine import IoCEngine
from core.scan_engine import ScanEngine, ScanResult, Finding, SeverityLevel, ScanOptions


SEVERITY_COLORS = {
    SeverityLevel.CRITICAL: "#ff3b3b",
    SeverityLevel.HIGH: "#ff8c00",
    SeverityLevel.MEDIUM: "#ffd700",
    SeverityLevel.LOW: "#00bfff",
    SeverityLevel.INFO: "#555577",
}


class LiveFindingItem(QFrame):
    def __init__(self, finding: Finding):
        super().__init__()
        self.setObjectName("liveFinding")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 10, 16, 10)
        layout.setSpacing(12)

        color = SEVERITY_COLORS.get(finding.severity, "#555577")

        sev_lbl = QLabel(finding.severity.value)
        sev_lbl.setObjectName("liveSev")
        sev_lbl.setFixedWidth(70)
        sev_lbl.setStyleSheet(
            f"color: {color}; border: 1px solid {color}; border-radius: 3px; "
            f"padding: 1px 6px; font-size: 10px; font-weight: bold; text-align: center;"
        )
        sev_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        check_lbl = QLabel(finding.check_name)
        check_lbl.setObjectName("liveCheck")
        check_lbl.setFixedWidth(160)

        title_lbl = QLabel(finding.title)
        title_lbl.setObjectName("liveTitle")
        title_lbl.setWordWrap(False)

        layout.addWidget(sev_lbl)
        layout.addWidget(check_lbl)
        layout.addWidget(title_lbl)
        layout.addStretch()

        if finding.severity not in (SeverityLevel.INFO,):
            self.setStyleSheet(
                f"QFrame#liveFinding {{ border-left: 2px solid {color}; }}"
            )


class ScanPage(QWidget):
    scan_complete = pyqtSignal(object)   # ScanResult
    navigate_to = pyqtSignal(str)

    def __init__(self, adb: ADBManager, ioc: IoCEngine, engine: ScanEngine):
        super().__init__()
        self.adb = adb
        self.ioc = ioc
        self.engine = engine
        self._device = None
        self._scan_thread = None
        self._is_scanning = False

        self._build_ui()
        self._wire_engine()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(48, 48, 48, 48)
        layout.setSpacing(0)

        # Header
        eyebrow = QLabel("STEP 2")
        eyebrow.setObjectName("pageEyebrow")
        title = QLabel("Run Scan")
        title.setObjectName("pageTitle")

        self._device_lbl = QLabel("No device selected. Go to Device tab first.")
        self._device_lbl.setObjectName("pageSubtitle")
        self._device_lbl.setWordWrap(True)

        layout.addWidget(eyebrow)
        layout.addWidget(title)
        layout.addSpacing(8)
        layout.addWidget(self._device_lbl)
        layout.addSpacing(32)

        # Scan checks selector
        checks_frame = QFrame()
        checks_frame.setObjectName("checksFrame")
        checks_layout = QVBoxLayout(checks_frame)
        checks_layout.setContentsMargins(24, 20, 24, 20)
        checks_layout.setSpacing(12)

        checks_title = QLabel("SCAN MODULES")
        checks_title.setObjectName("sectionLabel")
        checks_layout.addWidget(checks_title)

        self._check_boxes = {}
        modules = [
            ("packages", "Installed Packages", True),
            ("processes", "Running Processes", True),
            ("network", "Network Connections", True),
            ("graphite", "Graphite / Paragon", True),
            ("filesystem", "Filesystem Artifacts", True),
            ("system", "System Anomalies", True),
            ("apk_hashes", "APK Hash Analysis", True),
            ("bugreport", "Bugreport (slow)", False),
            ("backup", "Backup .ab deep scan", False),
        ]
        row_a = QHBoxLayout()
        row_b = QHBoxLayout()
        for i, (key, label, default_on) in enumerate(modules):
            cb = QCheckBox(label)
            cb.setChecked(default_on)
            cb.setObjectName("moduleCheck")
            self._check_boxes[key] = cb
            (row_a if i < 5 else row_b).addWidget(cb)
        checks_layout.addLayout(row_a)
        checks_layout.addLayout(row_b)

        backup_row = QHBoxLayout()
        backup_row.setSpacing(10)
        backup_lbl = QLabel("Backup file (.ab, unencrypted):")
        backup_lbl.setObjectName("pageSubtitle")
        self._backup_edit = QLineEdit()
        self._backup_edit.setObjectName("searchField")
        self._backup_edit.setPlaceholderText("Optional — required only if “Backup .ab deep scan” is enabled")
        backup_browse = QPushButton("Browse…")
        backup_browse.setObjectName("secondaryBtn")
        backup_browse.clicked.connect(self._browse_backup)
        backup_row.addWidget(backup_lbl)
        backup_row.addWidget(self._backup_edit, stretch=1)
        backup_row.addWidget(backup_browse)
        checks_layout.addLayout(backup_row)

        layout.addWidget(checks_frame)
        layout.addSpacing(20)

        # Action buttons
        btn_row = QHBoxLayout()
        btn_row.setSpacing(12)

        self._scan_btn = QPushButton("⬡  Start Full Scan")
        self._scan_btn.setObjectName("primaryBtn")
        self._scan_btn.setFixedHeight(44)
        self._scan_btn.clicked.connect(self._start_scan)
        self._scan_btn.setEnabled(False)

        self._cancel_btn = QPushButton("✕  Cancel")
        self._cancel_btn.setObjectName("dangerBtn")
        self._cancel_btn.setFixedHeight(44)
        self._cancel_btn.clicked.connect(self._cancel_scan)
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.hide()

        btn_row.addWidget(self._scan_btn)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)
        layout.addSpacing(20)

        # Progress section
        self._progress_frame = QFrame()
        self._progress_frame.setObjectName("progressFrame")
        prog_layout = QVBoxLayout(self._progress_frame)
        prog_layout.setContentsMargins(24, 20, 24, 20)
        prog_layout.setSpacing(10)

        prog_header = QHBoxLayout()
        self._prog_label = QLabel("Ready to scan.")
        self._prog_label.setObjectName("progressLabel")
        self._prog_pct = QLabel("0%")
        self._prog_pct.setObjectName("progressPct")
        prog_header.addWidget(self._prog_label)
        prog_header.addStretch()
        prog_header.addWidget(self._prog_pct)

        self._progress_bar = QProgressBar()
        self._progress_bar.setObjectName("scanProgressBar")
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._progress_bar.setTextVisible(False)
        self._progress_bar.setFixedHeight(6)

        prog_layout.addLayout(prog_header)
        prog_layout.addWidget(self._progress_bar)
        layout.addWidget(self._progress_frame)
        layout.addSpacing(20)

        # Live findings feed
        feed_title = QLabel("LIVE FINDINGS")
        feed_title.setObjectName("sectionLabel")
        layout.addWidget(feed_title)
        layout.addSpacing(8)

        self._feed_scroll = QScrollArea()
        self._feed_scroll.setWidgetResizable(True)
        self._feed_scroll.setObjectName("feedScroll")
        self._feed_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self._feed_container = QWidget()
        self._feed_layout = QVBoxLayout(self._feed_container)
        self._feed_layout.setContentsMargins(0, 0, 0, 0)
        self._feed_layout.setSpacing(4)
        self._feed_layout.addStretch()

        self._feed_empty = QLabel("Findings will appear here during the scan.")
        self._feed_empty.setObjectName("emptyLabel")
        self._feed_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._feed_layout.insertWidget(0, self._feed_empty)

        self._feed_scroll.setWidget(self._feed_container)
        layout.addWidget(self._feed_scroll)

    def _wire_engine(self):
        self.engine.on_progress = self._on_progress_threadsafe
        self.engine.on_finding = self._on_finding_threadsafe
        self.engine.on_complete = self._on_complete_threadsafe
        self.engine.on_error = self._on_error_threadsafe

    def set_device(self, device: AndroidDevice):
        self._device = device
        self._device_lbl.setText(
            f"Target device: {device.display_name}  ·  "
            f"Android {device.android_version}  ·  {device.serial}"
        )
        self._scan_btn.setEnabled(True)

    def _browse_backup(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Android backup (.ab)",
            "",
            "Android Backup (*.ab);;All files (*.*)",
        )
        if path:
            self._backup_edit.setText(path)

    def _start_scan(self):
        if not self._device:
            return
        enabled = {k for k, cb in self._check_boxes.items() if cb.isChecked()}
        if not enabled:
            QMessageBox.warning(self, "Scan", "Select at least one scan module.")
            return
        self._is_scanning = True
        self._scan_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)
        self._cancel_btn.show()
        self._clear_feed()
        self._set_progress(0, "Initializing scan...")
        opts = ScanOptions(
            enabled_modules=enabled,
            backup_ab_path=self._backup_edit.text().strip() or None,
        )
        self._scan_thread = self.engine.start_scan(self._device, opts)

    def _cancel_scan(self):
        self.engine.cancel()
        self._set_progress(0, "Scan cancelled.")
        self._scan_btn.setEnabled(True)
        self._cancel_btn.hide()
        self._is_scanning = False

    def _clear_feed(self):
        while self._feed_layout.count() > 0:
            item = self._feed_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        # Recreate empty label fresh
        self._feed_empty = QLabel("Findings will appear here during the scan.")
        self._feed_empty.setObjectName("emptyLabel")
        self._feed_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._feed_layout.addWidget(self._feed_empty)
        self._feed_layout.addStretch()

    # ── Thread-safe callbacks ──────────────────────────────────────────────

    def _on_progress_threadsafe(self, pct: int, message: str):
        from PyQt6.QtCore import QMetaObject, Qt
        QMetaObject.invokeMethod(
            self, "_set_progress",
            Qt.ConnectionType.QueuedConnection,
            Q_ARG(int, pct), Q_ARG(str, message)
        )

    def _on_finding_threadsafe(self, finding: Finding):
        from PyQt6.QtCore import QMetaObject, Qt
        QMetaObject.invokeMethod(
            self, "_add_finding",
            Qt.ConnectionType.QueuedConnection,
            Q_ARG(object, finding)
        )

    def _on_complete_threadsafe(self, result: ScanResult):
        from PyQt6.QtCore import QMetaObject, Qt
        QMetaObject.invokeMethod(
            self, "_on_scan_done",
            Qt.ConnectionType.QueuedConnection,
            Q_ARG(object, result)
        )

    def _on_error_threadsafe(self, error: str):
        from PyQt6.QtCore import QMetaObject, Qt
        QMetaObject.invokeMethod(
            self, "_set_progress",
            Qt.ConnectionType.QueuedConnection,
            Q_ARG(int, 0), Q_ARG(str, f"Error: {error}")
        )

    @pyqtSlot(int, str)
    def _set_progress(self, pct: int, message: str):
        self._progress_bar.setValue(pct)
        self._prog_label.setText(message)
        self._prog_pct.setText(f"{pct}%")

    @pyqtSlot(object)
    def _add_finding(self, finding: Finding):
        try:
            self._feed_empty.hide()
        except RuntimeError:
            pass
        item = LiveFindingItem(finding)
        self._feed_layout.insertWidget(self._feed_layout.count() - 1, item)
        # Auto-scroll to bottom
        self._feed_scroll.verticalScrollBar().setValue(
            self._feed_scroll.verticalScrollBar().maximum()
        )

    @pyqtSlot(object)
    def _on_scan_done(self, result: ScanResult):
        self._is_scanning = False
        self._scan_btn.setEnabled(True)
        self._cancel_btn.hide()
        self._set_progress(100, f"Scan complete — {result.overall_verdict}")
        self.scan_complete.emit(result)
