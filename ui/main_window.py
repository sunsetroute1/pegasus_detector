"""
Main Window — Top-level application window and navigation controller.
"""

from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QStackedWidget, QLabel, QPushButton, QFrame, QSizePolicy
)
from PyQt6.QtCore import Qt, QSize, pyqtSignal, QThread, pyqtSlot
from PyQt6.QtGui import QFont, QIcon, QColor, QPalette

from core.adb_manager import ADBManager
from core.ioc_engine import IoCEngine
from core.scan_engine import ScanEngine

from ui.pages.home_page import HomePage
from ui.pages.device_page import DevicePage
from ui.pages.scan_page import ScanPage
from ui.pages.results_page import ResultsPage
from ui.pages.ioc_page import IoCPage
from ui.pages.about_page import AboutPage
from ui.widgets.sidebar import Sidebar
from ui.widgets.status_bar import AppStatusBar


class MainWindow(QMainWindow):
    status_message = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Pegasus Detector — Forensic Analysis Tool")
        self.setMinimumSize(1200, 760)
        self.resize(1400, 860)

        # ── Core Engines ──────────────────────────────────────────────────
        self.adb = ADBManager()
        self.ioc = IoCEngine()
        self.scan_engine = ScanEngine(self.adb, self.ioc)

        # Wire engine callbacks to UI
        self.adb.on_status_change = self._on_status
        self.adb.on_error = self._on_error
        self.ioc.on_status = self._on_status
        self.ioc.on_error = self._on_error

        # ── Build UI ──────────────────────────────────────────────────────
        self._setup_ui()
        self._connect_signals()

        # Initial device refresh
        self._refresh_devices()

    def _setup_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QHBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Sidebar navigation
        self.sidebar = Sidebar()
        root_layout.addWidget(self.sidebar)

        # Main content area
        content_area = QWidget()
        content_area.setObjectName("contentArea")
        content_layout = QVBoxLayout(content_area)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)

        # Page stack
        self.stack = QStackedWidget()
        self.stack.setObjectName("pageStack")

        # Pages
        self.page_home = HomePage(self.adb, self.ioc)
        self.page_device = DevicePage(self.adb)
        self.page_scan = ScanPage(self.adb, self.ioc, self.scan_engine)
        self.page_results = ResultsPage()
        self.page_ioc = IoCPage(self.ioc)
        self.page_about = AboutPage()

        self.pages = {
            "home": (0, self.page_home),
            "device": (1, self.page_device),
            "scan": (2, self.page_scan),
            "results": (3, self.page_results),
            "ioc": (4, self.page_ioc),
            "about": (5, self.page_about),
        }

        for _, (_, page) in self.pages.items():
            self.stack.addWidget(page)

        content_layout.addWidget(self.stack)

        # Status bar
        self.app_status = AppStatusBar()
        content_layout.addWidget(self.app_status)

        root_layout.addWidget(content_area)

    def _connect_signals(self):
        self.sidebar.nav_requested.connect(self._navigate)
        self.status_message.connect(self.app_status.set_message)

        # Page cross-connections
        self.page_device.device_selected.connect(self._on_device_selected)
        self.page_scan.scan_complete.connect(self._on_scan_complete)
        self.page_scan.navigate_to.connect(self._navigate)
        self.page_home.navigate_to.connect(self._navigate)

    def _navigate(self, page_name: str):
        if page_name in self.pages:
            idx, _ = self.pages[page_name]
            self.stack.setCurrentIndex(idx)
            self.sidebar.set_active(page_name)

    def _refresh_devices(self):
        devices = self.adb.refresh_devices()
        self.page_device.update_devices(devices)
        self.page_home.update_device_count(len(devices))
        if devices:
            self._on_status(f"{len(devices)} device(s) detected.")
        else:
            self._on_status("No devices connected. Enable USB Debugging and connect device.")

    def _on_device_selected(self, device):
        self.page_scan.set_device(device)
        self._navigate("scan")
        self._on_status(f"Device selected: {device.display_name}")

    def _on_scan_complete(self, result):
        self.page_results.load_result(result)
        self._navigate("results")

    @pyqtSlot(str)
    def _on_status(self, message: str):
        self.status_message.emit(message)

    @pyqtSlot(str)
    def _on_error(self, error: str):
        self.status_message.emit(f"ERROR: {error}")
        self.app_status.set_error(error)
