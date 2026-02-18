"""
IoC Page — Browse, search, and update the Pegasus Indicator of Compromise database.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QScrollArea, QLineEdit,
    QComboBox, QTableWidget, QTableWidgetItem, QHeaderView
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor

from core.ioc_engine import IoCEngine, IoCType, IoCSource


TYPE_LABELS = {
    IoCType.DOMAIN: "Domain",
    IoCType.IP_ADDRESS: "IP Address",
    IoCType.PROCESS_NAME: "Process",
    IoCType.PACKAGE_NAME: "Package",
    IoCType.FILE_PATH: "File Path",
    IoCType.FILE_HASH_MD5: "MD5 Hash",
    IoCType.FILE_HASH_SHA256: "SHA256 Hash",
    IoCType.CERTIFICATE_HASH: "Cert Hash",
    IoCType.URL: "URL",
    IoCType.EMAIL: "Email",
}


class IoCPage(QWidget):
    def __init__(self, ioc: IoCEngine):
        super().__init__()
        self.ioc = ioc
        self._build_ui()
        self._populate_table()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(48, 48, 48, 48)
        layout.setSpacing(0)

        # Header
        eyebrow = QLabel("INTELLIGENCE")
        eyebrow.setObjectName("pageEyebrow")
        title = QLabel("IoC Database")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Pegasus Indicators of Compromise sourced from Amnesty International Tech, "
            "Citizen Lab, and Lookout Security. Used to match against device forensic data during scans."
        )
        subtitle.setObjectName("pageSubtitle")
        subtitle.setWordWrap(True)

        layout.addWidget(eyebrow)
        layout.addWidget(title)
        layout.addSpacing(8)
        layout.addWidget(subtitle)
        layout.addSpacing(32)

        # Stats row
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(12)
        stats = self.ioc.get_stats()
        last = self.ioc.get_last_updated()

        stat_items = [
            ("Total IoCs", str(stats.get("total", 0)), "#7c5cfc"),
            ("Domains", str(stats.get("domain", 0)), "#00d4aa"),
            ("IPs", str(stats.get("ip", 0)), "#ff8c00"),
            ("Processes", str(stats.get("process", 0)), "#ffd700"),
            ("Packages", str(stats.get("package", 0)), "#ff3b3b"),
            ("File Paths", str(stats.get("filepath", 0)), "#00bfff"),
        ]
        for label, value, color in stat_items:
            card = QFrame()
            card.setObjectName("statCard")
            c_layout = QVBoxLayout(card)
            c_layout.setContentsMargins(16, 12, 16, 12)
            v = QLabel(value)
            v.setObjectName("statValue")
            v.setStyleSheet(f"color: {color};")
            l = QLabel(label)
            l.setObjectName("statLabel")
            c_layout.addWidget(v)
            c_layout.addWidget(l)
            stats_layout.addWidget(card)

        layout.addLayout(stats_layout)
        layout.addSpacing(24)

        # Toolbar
        toolbar = QHBoxLayout()
        toolbar.setSpacing(12)

        self._search = QLineEdit()
        self._search.setObjectName("searchField")
        self._search.setPlaceholderText("Search indicators...")
        self._search.textChanged.connect(self._filter_table)

        self._type_filter = QComboBox()
        self._type_filter.setObjectName("filterCombo")
        self._type_filter.addItem("All Types")
        for t in IoCType:
            self._type_filter.addItem(TYPE_LABELS.get(t, t.value), t)
        self._type_filter.currentIndexChanged.connect(self._filter_table)

        update_btn = QPushButton("⟳  Update from Network")
        update_btn.setObjectName("secondaryBtn")
        update_btn.clicked.connect(self._update_iocs)

        toolbar.addWidget(self._search)
        toolbar.addWidget(self._type_filter)
        toolbar.addStretch()
        toolbar.addWidget(update_btn)
        layout.addLayout(toolbar)
        layout.addSpacing(12)

        if last:
            last_lbl = QLabel(f"Last updated: {last[:19].replace('T', ' ')} UTC")
            last_lbl.setObjectName("lastUpdated")
            layout.addWidget(last_lbl)
            layout.addSpacing(8)

        # Table
        self._table = QTableWidget()
        self._table.setObjectName("iocTable")
        self._table.setColumnCount(5)
        self._table.setHorizontalHeaderLabels(["Value", "Type", "Source", "Campaign", "Confidence"])
        self._table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self._table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self._table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self._table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self._table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.setAlternatingRowColors(True)
        self._table.setShowGrid(False)

        layout.addWidget(self._table)

    def _populate_table(self, filter_text: str = "", filter_type=None):
        self._table.setRowCount(0)

        for ioc in self.ioc.iocs:
            # Apply filters
            if filter_text and filter_text.lower() not in ioc.value.lower():
                continue
            if filter_type and ioc.ioc_type != filter_type:
                continue

            row = self._table.rowCount()
            self._table.insertRow(row)

            items = [
                ioc.value,
                TYPE_LABELS.get(ioc.ioc_type, ioc.ioc_type.value),
                ioc.source.value,
                ioc.campaign or "—",
                f"{int(ioc.confidence * 100)}%",
            ]
            for col, text in enumerate(items):
                item = QTableWidgetItem(text)
                item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
                self._table.setItem(row, col, item)

    def _filter_table(self):
        text = self._search.text()
        idx = self._type_filter.currentIndex()
        filter_type = self._type_filter.itemData(idx) if idx > 0 else None
        self._populate_table(text, filter_type)

    def _update_iocs(self):
        self.ioc.update_from_network()
        self._populate_table()
