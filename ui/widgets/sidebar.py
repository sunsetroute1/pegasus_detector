"""
Sidebar — Navigation panel with page links and system status indicators.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QPushButton,
    QFrame, QSpacerItem, QSizePolicy
)
from PyQt6.QtCore import Qt, pyqtSignal, QSize
from PyQt6.QtGui import QFont, QIcon


NAV_ITEMS = [
    ("home",    "⌂",  "Home"),
    ("device",  "◉",  "Device"),
    ("scan",    "⬡",  "Scan"),
    ("results", "▦",  "Results"),
    ("ioc",     "⚑",  "IoC Database"),
    ("about",   "?",  "About"),
]


class NavButton(QPushButton):
    def __init__(self, icon_char: str, label: str, page_key: str):
        super().__init__()
        self.page_key = page_key
        self.setCheckable(True)
        self.setFixedHeight(52)
        self.setObjectName("navButton")

        layout_widget = QWidget(self)
        layout_widget.setGeometry(0, 0, 220, 52)
        layout_widget.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

        from PyQt6.QtWidgets import QHBoxLayout
        inner = QHBoxLayout(layout_widget)
        inner.setContentsMargins(20, 0, 20, 0)
        inner.setSpacing(14)

        icon_lbl = QLabel(icon_char)
        icon_lbl.setObjectName("navIcon")
        icon_lbl.setFixedWidth(20)
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        text_lbl = QLabel(label)
        text_lbl.setObjectName("navText")

        inner.addWidget(icon_lbl)
        inner.addWidget(text_lbl)
        inner.addStretch()


class Sidebar(QWidget):
    nav_requested = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.setObjectName("sidebar")
        self.setFixedWidth(220)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Logo area
        logo_frame = QFrame()
        logo_frame.setObjectName("sidebarLogo")
        logo_frame.setFixedHeight(80)
        logo_layout = QVBoxLayout(logo_frame)
        logo_layout.setContentsMargins(20, 0, 20, 0)

        title = QLabel("PEGASUS")
        title.setObjectName("logoTitle")
        subtitle = QLabel("DETECTOR")
        subtitle.setObjectName("logoSubtitle")

        logo_layout.addStretch()
        logo_layout.addWidget(title)
        logo_layout.addWidget(subtitle)
        logo_layout.addStretch()

        layout.addWidget(logo_frame)

        # Divider
        div = QFrame()
        div.setObjectName("sidebarDivider")
        div.setFixedHeight(1)
        layout.addWidget(div)

        layout.addSpacing(16)

        # Nav buttons
        self._buttons = {}
        for key, icon, label in NAV_ITEMS:
            btn = NavButton(icon, label, key)
            btn.clicked.connect(lambda checked, k=key: self.nav_requested.emit(k))
            self._buttons[key] = btn
            layout.addWidget(btn)

        layout.addStretch()

        # Version label
        ver = QLabel("v1.0.0  —  Open Forensics Project")
        ver.setObjectName("sidebarVersion")
        ver.setWordWrap(True)
        layout.addWidget(ver)
        layout.addSpacing(20)

        # Set default active
        self.set_active("home")

    def set_active(self, page_key: str):
        for key, btn in self._buttons.items():
            btn.setChecked(key == page_key)
