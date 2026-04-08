"""
Pegasus Detector - Main Entry Point
A forensic ADB-based tool for detecting Pegasus spyware on Android devices.
"""

import logging
import sys
import os

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QFontDatabase
from ui.main_window import MainWindow


def main():
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="LOG: %(message)s",
        )

    app = QApplication(sys.argv)
    app.setApplicationName("Pegasus Detector")
    app.setApplicationVersion("1.0.0")
    app.setOrganizationName("Open Forensics Project")

    # Load stylesheet
    style_path = os.path.join(os.path.dirname(__file__), "ui", "style.qss")
    if os.path.exists(style_path):
        with open(style_path, "r", encoding="utf-8") as f:
            app.setStyleSheet(f.read())

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
