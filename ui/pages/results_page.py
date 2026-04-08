"""
Results Page — Displays scan findings with severity breakdown, details, and export options.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QScrollArea, QTabWidget,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QTextEdit, QFileDialog, QSizePolicy,
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor

from core.scan_engine import ScanResult, Finding, SeverityLevel, ScanStatus
from core.report_generator import ReportGenerator


SEVERITY_COLORS = {
    SeverityLevel.CRITICAL: "#ff3b3b",
    SeverityLevel.HIGH: "#ff8c00",
    SeverityLevel.MEDIUM: "#ffd700",
    SeverityLevel.LOW: "#00bfff",
    SeverityLevel.INFO: "#555577",
}

VERDICT_COLORS = {
    "LIKELY COMPROMISED": "#ff3b3b",
    "SUSPICIOUS": "#ff8c00",
    "ANOMALIES DETECTED": "#ffd700",
    "LOW RISK": "#00bfff",
    "NO INDICATORS FOUND": "#00d4aa",
    "SCAN FAILED": "#ff3b3b",
    "SCAN CANCELLED": "#ffd700",
}


class VerdictBanner(QFrame):
    def __init__(self):
        super().__init__()
        self.setObjectName("verdictBanner")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(32)

        verdict_layout = QVBoxLayout()
        self._verdict_label = QLabel("VERDICT")
        self._verdict_label.setObjectName("verdictLabel")
        self._verdict_value = QLabel("—")
        self._verdict_value.setObjectName("verdictValue")
        verdict_layout.addWidget(self._verdict_label)
        verdict_layout.addWidget(self._verdict_value)

        counts_layout = QHBoxLayout()
        counts_layout.setSpacing(24)

        self._crit_lbl = self._make_count("CRITICAL", "#ff3b3b")
        self._high_lbl = self._make_count("HIGH", "#ff8c00")
        self._med_lbl = self._make_count("MEDIUM", "#ffd700")

        counts_layout.addLayout(self._crit_lbl[0])
        counts_layout.addLayout(self._high_lbl[0])
        counts_layout.addLayout(self._med_lbl[0])

        layout.addLayout(verdict_layout)
        layout.addStretch()
        layout.addLayout(counts_layout)

    def _make_count(self, label, color):
        layout = QVBoxLayout()
        layout.setSpacing(4)
        val = QLabel("0")
        val.setObjectName("countValue")
        val.setStyleSheet(f"color: {color}; font-size: 28px; font-weight: 800;")
        lbl = QLabel(label)
        lbl.setObjectName("countLabel")
        lbl.setStyleSheet(f"color: {color}; font-size: 10px; letter-spacing: 1px;")
        layout.addWidget(val, alignment=Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(lbl, alignment=Qt.AlignmentFlag.AlignCenter)
        return layout, val

    def update(self, result: ScanResult):
        verdict = result.overall_verdict
        color = VERDICT_COLORS.get(verdict, "#aaa")
        self._verdict_value.setText(verdict)
        self._verdict_value.setStyleSheet(f"color: {color};")
        self._crit_lbl[1].setText(str(result.critical_count))
        self._high_lbl[1].setText(str(result.high_count))
        self._med_lbl[1].setText(str(result.medium_count))

        border_color = color
        self.setStyleSheet(
            f"QFrame#verdictBanner {{ border-left: 4px solid {border_color}; }}"
        )


class FindingDetailCard(QFrame):
    def __init__(self, finding: Finding):
        super().__init__()
        self.setObjectName("findingCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(8)

        if finding.review_status:
            color = "#2e7d32"
        else:
            color = SEVERITY_COLORS.get(finding.severity, "#555")

        # Header
        header = QHBoxLayout()
        if finding.review_status:
            safe_lbl = QLabel("REVIEWED SAFE")
            safe_lbl.setStyleSheet(
                "color: #fff; background: #2e7d32; border-radius: 3px; "
                "padding: 2px 8px; font-size: 10px; font-weight: bold;"
            )
            rs = QLabel(finding.review_status.replace("_", " ").upper())
            rs.setStyleSheet(
                "color: #2e7d32; background: #2e7d3322; border: 1px solid #2e7d32; "
                "border-radius: 3px; padding: 2px 6px; font-size: 9px; font-weight: bold;"
            )
            header.addWidget(safe_lbl)
            header.addWidget(rs)
        sev = QLabel(finding.severity.value)
        sev.setStyleSheet(
            f"color: {color}; background: {color}22; border: 1px solid {color}; "
            f"border-radius: 3px; padding: 2px 8px; font-size: 10px; font-weight: bold;"
        )
        check = QLabel(finding.check_name)
        check.setObjectName("findingCheck")
        conf = QLabel(f"Confidence: {int(finding.confidence * 100)}%")
        conf.setObjectName("findingConf")
        header.addWidget(sev)
        header.addWidget(check)
        header.addStretch()
        header.addWidget(conf)

        title = QLabel(finding.title)
        title.setObjectName("findingTitle")
        title.setWordWrap(True)
        title.setStyleSheet(f"color: {color};")

        detail = QLabel(finding.detail)
        detail.setObjectName("findingDetail")
        detail.setWordWrap(True)

        layout.addLayout(header)
        layout.addWidget(title)
        layout.addWidget(detail)

        if finding.evidence:
            ev_label = QLabel("Evidence:")
            ev_label.setObjectName("sectionLabel")
            ev_text = QTextEdit()
            ev_text.setObjectName("evidenceText")
            ev_text.setPlainText(finding.evidence[:1000])
            ev_text.setReadOnly(True)
            ev_text.setFixedHeight(80)
            layout.addWidget(ev_label)
            layout.addWidget(ev_text)

        if finding.recommendation:
            rec = QLabel(f"→  {finding.recommendation}")
            rec.setObjectName("findingRec")
            rec.setWordWrap(True)
            rec.setStyleSheet("color: #ffd700;")
            layout.addWidget(rec)

        if finding.ioc_match:
            ioc = finding.ioc_match
            ioc_frame = QFrame()
            ioc_frame.setObjectName("iocMatchFrame")
            ioc_layout = QHBoxLayout(ioc_frame)
            ioc_layout.setContentsMargins(12, 8, 12, 8)
            ioc_layout.setSpacing(16)
            ioc_layout.addWidget(QLabel(f"IoC: {ioc.value}"))
            ioc_layout.addWidget(QLabel(f"Type: {ioc.ioc_type.value}"))
            ioc_layout.addWidget(QLabel(f"Source: {ioc.source.value}"))
            ioc_layout.addWidget(QLabel(f"Campaign: {ioc.campaign}"))
            ioc_layout.addStretch()
            layout.addWidget(ioc_frame)

        self.setStyleSheet(
            self.styleSheet() +
            f"QFrame#findingCard {{ border-left: 3px solid {color}; }}"
        )


class ResultsPage(QWidget):
    def __init__(self):
        super().__init__()
        self._result = None
        self._reporter = ReportGenerator()
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(48, 48, 48, 48)
        layout.setSpacing(0)

        # Header
        eyebrow = QLabel("STEP 3")
        eyebrow.setObjectName("pageEyebrow")
        title = QLabel("Scan Results")
        title.setObjectName("pageTitle")
        self._subtitle = QLabel("No scan has been run yet.")
        self._subtitle.setObjectName("pageSubtitle")

        layout.addWidget(eyebrow)
        layout.addWidget(title)
        layout.addSpacing(8)
        layout.addWidget(self._subtitle)
        layout.addSpacing(24)

        # Verdict banner
        self._verdict = VerdictBanner()
        layout.addWidget(self._verdict)
        layout.addSpacing(20)

        # Export buttons
        export_row = QHBoxLayout()
        export_row.setSpacing(10)

        self._export_json_btn = QPushButton("⬇  Export JSON")
        self._export_json_btn.setObjectName("secondaryBtn")
        self._export_json_btn.clicked.connect(self._export_json)
        self._export_json_btn.setEnabled(False)

        self._export_html_btn = QPushButton("⬇  Export HTML Report")
        self._export_html_btn.setObjectName("secondaryBtn")
        self._export_html_btn.clicked.connect(self._export_html)
        self._export_html_btn.setEnabled(False)

        export_row.addWidget(self._export_json_btn)
        export_row.addWidget(self._export_html_btn)
        export_row.addStretch()
        layout.addLayout(export_row)
        layout.addSpacing(20)

        # Findings list
        findings_label = QLabel("FINDINGS")
        findings_label.setObjectName("sectionLabel")
        layout.addWidget(findings_label)
        layout.addSpacing(8)

        self._findings_tabs = QTabWidget()
        self._findings_tabs.setObjectName("findingsTabs")

        # Tab 1: severity order (default)
        sev_tab = QWidget()
        sev_outer = QVBoxLayout(sev_tab)
        sev_outer.setContentsMargins(0, 0, 0, 0)
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setObjectName("findingsScroll")
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._findings_container = QWidget()
        self._findings_layout = QVBoxLayout(self._findings_container)
        self._findings_layout.setContentsMargins(0, 0, 0, 0)
        self._findings_layout.setSpacing(10)
        self._findings_layout.addStretch()
        self._empty_lbl = QLabel("Run a scan to see results here.")
        self._empty_lbl.setObjectName("emptyLabel")
        self._empty_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._findings_layout.insertWidget(0, self._empty_lbl)
        self._scroll.setWidget(self._findings_container)
        sev_outer.addWidget(self._scroll)
        self._findings_tabs.addTab(sev_tab, "By severity")

        # Tab 2: chronological timeline
        time_tab = QWidget()
        time_outer = QVBoxLayout(time_tab)
        time_outer.setContentsMargins(0, 0, 0, 0)
        self._timeline_scroll = QScrollArea()
        self._timeline_scroll.setWidgetResizable(True)
        self._timeline_scroll.setObjectName("timelineScroll")
        self._timeline_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._timeline_container = QWidget()
        self._timeline_layout = QVBoxLayout(self._timeline_container)
        self._timeline_layout.setContentsMargins(0, 0, 0, 0)
        self._timeline_layout.setSpacing(16)
        self._timeline_layout.addStretch()
        self._timeline_empty = QLabel("Timeline appears after a scan.")
        self._timeline_empty.setObjectName("emptyLabel")
        self._timeline_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._timeline_layout.insertWidget(0, self._timeline_empty)
        self._timeline_scroll.setWidget(self._timeline_container)
        time_outer.addWidget(self._timeline_scroll)
        self._findings_tabs.addTab(time_tab, "Timeline")

        # Tab 3: reviewed-safe (kernel threads, AOSP allowlist)
        safe_tab = QWidget()
        safe_outer = QVBoxLayout(safe_tab)
        safe_outer.setContentsMargins(0, 0, 0, 0)
        self._safe_scroll = QScrollArea()
        self._safe_scroll.setWidgetResizable(True)
        self._safe_scroll.setObjectName("safeScroll")
        self._safe_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._safe_container = QWidget()
        self._safe_layout = QVBoxLayout(self._safe_container)
        self._safe_layout.setContentsMargins(0, 0, 0, 0)
        self._safe_layout.setSpacing(10)
        self._safe_layout.addStretch()
        self._safe_empty = QLabel(
            "Allowlisted AOSP daemons and skipped kernel threads appear here after a scan."
        )
        self._safe_empty.setObjectName("emptyLabel")
        self._safe_empty.setWordWrap(True)
        self._safe_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._safe_layout.insertWidget(0, self._safe_empty)
        self._safe_scroll.setWidget(self._safe_container)
        safe_outer.addWidget(self._safe_scroll)
        self._findings_tabs.addTab(safe_tab, "Reviewed safe")

        layout.addWidget(self._findings_tabs)

    def load_result(self, result: ScanResult):
        self._result = result
        self._verdict.update(result)

        status_note = ""
        if result.status == ScanStatus.ERROR:
            status_note = "  ·  Status: error"
        elif result.status == ScanStatus.CANCELLED:
            status_note = "  ·  Status: cancelled"

        completed = (result.completed_at or "")[:19].replace("T", " ")
        self._subtitle.setText(
            f"Device: {result.device.display_name}  ·  "
            f"Scan ID: {result.scan_id}  ·  "
            f"Completed: {completed} UTC"
            f"{status_note}"
        )

        # Clear old finding cards only — keep _empty_lbl at index 0 and stretch at end.
        # (Taking index 0 used to delete the placeholder label, then .hide() crashed later.)
        while self._findings_layout.count() > 2:
            item = self._findings_layout.takeAt(1)
            w = item.widget()
            if w is not None:
                w.deleteLater()

        # Same for timeline: keep _timeline_empty + stretch.
        while self._timeline_layout.count() > 2:
            item = self._timeline_layout.takeAt(1)
            w = item.widget()
            if w is not None:
                w.deleteLater()

        while self._safe_layout.count() > 2:
            item = self._safe_layout.takeAt(1)
            w = item.widget()
            if w is not None:
                w.deleteLater()

        # Sort: CRITICAL first, then HIGH, MEDIUM, LOW, INFO
        order = {
            SeverityLevel.CRITICAL: 0, SeverityLevel.HIGH: 1,
            SeverityLevel.MEDIUM: 2, SeverityLevel.LOW: 3, SeverityLevel.INFO: 4
        }
        reviewed_safe = [f for f in result.findings if f.review_status]
        alert_findings = [f for f in result.findings if not f.review_status]
        sorted_findings = sorted(alert_findings, key=lambda f: order.get(f.severity, 5))
        timeline_findings = sorted(alert_findings, key=lambda f: f.timestamp or "")
        safe_sorted = sorted(
            reviewed_safe,
            key=lambda f: (f.review_status or "", f.title),
        )

        self._findings_tabs.setTabText(2, f"Reviewed safe ({len(safe_sorted)})")

        if sorted_findings:
            self._empty_lbl.hide()
            for finding in sorted_findings:
                card = FindingDetailCard(finding)
                self._findings_layout.insertWidget(
                    self._findings_layout.count() - 1, card
                )
        else:
            self._empty_lbl.setText(
                "No alert-level findings in this scan. "
                "See the Reviewed safe tab for kernel threads and AOSP allowlisted daemons."
                if safe_sorted
                else "No findings from this scan."
            )
            self._empty_lbl.show()

        if safe_sorted:
            self._safe_empty.hide()
            for finding in safe_sorted:
                card = FindingDetailCard(finding)
                self._safe_layout.insertWidget(
                    self._safe_layout.count() - 1, card
                )
        else:
            self._safe_empty.setText(
                "No allowlisted processes recorded for this scan."
            )
            self._safe_empty.show()

        if timeline_findings:
            self._timeline_empty.hide()
            for finding in timeline_findings:
                row = QFrame()
                row.setObjectName("timelineRow")
                rlay = QHBoxLayout(row)
                rlay.setContentsMargins(0, 0, 0, 0)
                rlay.setSpacing(16)
                ts = finding.timestamp[:19].replace("T", " ") if finding.timestamp else "—"
                ts_lbl = QLabel(ts)
                ts_lbl.setObjectName("timelineTs")
                ts_lbl.setFixedWidth(140)
                ts_lbl.setStyleSheet("color: #7c7c9e; font-size: 11px;")
                dot = QFrame()
                dot.setFixedSize(10, 10)
                color = SEVERITY_COLORS.get(finding.severity, "#555577")
                dot.setStyleSheet(
                    f"background: {color}; border-radius: 5px; border: none;"
                )
                card = FindingDetailCard(finding)
                rlay.addWidget(ts_lbl)
                rlay.addWidget(dot, alignment=Qt.AlignmentFlag.AlignTop)
                rlay.addWidget(card, stretch=1)
                self._timeline_layout.insertWidget(
                    self._timeline_layout.count() - 1, row
                )
        else:
            self._timeline_empty.setText("No findings to show on the timeline.")
            self._timeline_empty.show()

        self._export_json_btn.setEnabled(True)
        self._export_html_btn.setEnabled(True)

    def _export_json(self):
        if not self._result:
            return
        path = self._reporter.export_json(self._result)
        self._show_export_success(path)

    def _export_html(self):
        if not self._result:
            return
        path = self._reporter.export_html(self._result)
        self._show_export_success(path)

    def _show_export_success(self, path: str):
        from PyQt6.QtWidgets import QMessageBox
        msg = QMessageBox(self)
        msg.setWindowTitle("Export Complete")
        msg.setText(f"Report saved to:\n{path}")
        msg.setIcon(QMessageBox.Icon.Information)
        msg.exec()
