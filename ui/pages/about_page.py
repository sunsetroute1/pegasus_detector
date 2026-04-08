"""About page."""

from PyQt6.QtWidgets import QWidget, QVBoxLayout, QLabel, QFrame
from PyQt6.QtCore import Qt


class AboutPage(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(48, 48, 48, 48)
        layout.setSpacing(0)

        eyebrow = QLabel("INFORMATION")
        eyebrow.setObjectName("pageEyebrow")
        title = QLabel("About Pegasus Detector")
        title.setObjectName("pageTitle")

        layout.addWidget(eyebrow)
        layout.addWidget(title)
        layout.addSpacing(32)

        sections = [
            ("What is this tool?",
             "Pegasus Detector is an open-source ADB-based forensic tool for detecting "
             "indicators of Pegasus spyware on Android devices. It is designed for journalists, "
             "activists, human rights defenders, security researchers, and anyone at elevated risk "
             "of being targeted by nation-state surveillance."),

            ("How it works",
             "The tool connects to your Android device via USB using ADB (Android Debug Bridge) "
             "and performs multiple forensic checks: installed packages, running processes, "
             "network connections, Paragon Graphite–specific log markers (e.g. BIGPRETZEL), "
             "filesystem artifacts, system logs, and system state anomalies. "
             "Results are matched against Pegasus IoCs and a small set of public Graphite/Paragon "
             "indicators from Citizen Lab reporting. This app does not block malware."),

            ("Important limitations",
             "No tool can guarantee 100% detection of Pegasus. The spyware is engineered by a "
             "well-funded nation-state contractor and evolves continuously. A clean result does "
             "not guarantee no infection — only that no KNOWN indicators were found. "
             "When in doubt, consult a professional forensic analyst. "
             "If you believe you are at high risk, consider replacing the device entirely."),

            ("IoC Sources",
             "• Amnesty International Technology Team (amnesty.org/tech)\n"
             "• Citizen Lab, University of Toronto (citizenlab.ca)\n"
             "• Lookout Security Intelligence\n"
             "• Community-contributed indicators"),

            ("GraphBurn (separate Android app)",
             "This repository also includes **GraphBurn**, a standalone Android app "
             "(Kotlin) for on-device network monitoring and detection — not part of this "
             "desktop program. Build it from the `android/network-guard/` folder; see "
             "that README. Optional ADB TCP bridge is documented there for external tools."),

            ("Version", "1.0.0 — Open Forensics Project"),
        ]

        for section_title, section_body in sections:
            frame = QFrame()
            frame.setObjectName("aboutSection")
            s_layout = QVBoxLayout(frame)
            s_layout.setContentsMargins(24, 20, 24, 20)
            s_layout.setSpacing(10)

            t = QLabel(section_title.upper())
            t.setObjectName("sectionLabel")
            b = QLabel(section_body)
            b.setObjectName("aboutBody")
            b.setWordWrap(True)

            s_layout.addWidget(t)
            s_layout.addWidget(b)
            layout.addWidget(frame)
            layout.addSpacing(12)

        layout.addStretch()
