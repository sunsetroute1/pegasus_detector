"""Status bar widget shown at the bottom of the application."""

from PyQt6.QtWidgets import QWidget, QHBoxLayout, QLabel
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor


class AppStatusBar(QWidget):
    def __init__(self):
        super().__init__()
        self.setObjectName("appStatusBar")
        self.setFixedHeight(28)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 0, 16, 0)
        layout.setSpacing(12)

        self._indicator = QLabel("●")
        self._indicator.setObjectName("statusIndicator")
        self._indicator.setFixedWidth(14)

        self._message = QLabel("Initializing...")
        self._message.setObjectName("statusMessage")

        self._right = QLabel("Pegasus Detector v1.0.0")
        self._right.setObjectName("statusRight")

        layout.addWidget(self._indicator)
        layout.addWidget(self._message)
        layout.addStretch()
        layout.addWidget(self._right)

        self._is_error = False
        self._clear_timer = QTimer()
        self._clear_timer.timeout.connect(self._clear_error)

    def set_message(self, message: str):
        if not self._is_error:
            self._message.setText(message)
            self._indicator.setProperty("class", "ok")
            self._indicator.style().unpolish(self._indicator)
            self._indicator.style().polish(self._indicator)

    def set_error(self, error: str):
        self._is_error = True
        self._message.setText(f"⚠  {error}")
        self._indicator.setProperty("class", "error")
        self._indicator.style().unpolish(self._indicator)
        self._indicator.style().polish(self._indicator)
        self._clear_timer.start(8000)

    def _clear_error(self):
        self._is_error = False
        self._clear_timer.stop()
        self._indicator.setProperty("class", "ok")
        self._indicator.style().unpolish(self._indicator)
        self._indicator.style().polish(self._indicator)
