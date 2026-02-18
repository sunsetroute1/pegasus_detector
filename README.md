# Pegasus Detector
### ADB-Based Android Forensic Analysis Tool for Windows

A GUI-driven forensic tool for detecting Pegasus spyware indicators on Android devices.
Built for journalists, activists, human rights defenders, and security researchers.

---

## Option A — Run directly (no install)

```bat
run.bat
```
Installs Python dependencies on first run, then launches immediately.
Requires Python 3.10+ from https://python.org

---

## Option B — Build a Windows installer (.exe setup)

### Prerequisites
| Tool | Download |
|------|----------|
| Python 3.10+ | https://python.org |
| NSIS 3.x | https://nsis.sourceforge.io/Download |
| ADB platform-tools | https://developer.android.com/studio/releases/platform-tools |

### Steps

**1. Install Python dependencies + PyInstaller:**
```
pip install PyQt6 requests pyinstaller
```

**2. Generate installer artwork (optional but recommended):**
```
pip install Pillow
python assets/generate_assets.py
```

**3. Download ADB platform-tools** and extract into a `platform-tools\` folder
next to `main.py`. The installer will bundle ADB alongside the app.

**4. Build:**
```
build_installer.bat
```

This will:
- Bundle the app into `dist\PegasusDetector.exe` via PyInstaller
- Bundle ADB into `dist\platform-tools\`
- Compile `PegasusDetector_Setup_1.0.0.exe` via NSIS

### What the installer does
- Installs `PegasusDetector.exe` to `Program Files\PegasusDetector\`
- Installs ADB and adds it to system PATH
- Creates Desktop and Start Menu shortcuts
- Registers in Add/Remove Programs
- Clean uninstaller included (optionally preserves scan reports)

---

## Project Structure

```
pegasus_detector/
├── main.py                    # Entry point
├── run.bat                    # Quick launch (no install needed)
├── build_installer.bat        # Full build script
├── requirements.txt
├── assets/
│   ├── generate_assets.py     # Auto-generate installer artwork
│   └── README.md
├── installer/
│   ├── pegasus_detector.nsi   # NSIS installer script
│   ├── pegasus_detector.spec  # PyInstaller spec
│   └── version_info.txt       # Windows exe version metadata
├── core/
│   ├── adb_manager.py
│   ├── ioc_engine.py
│   ├── scan_engine.py
│   └── report_generator.py
├── ui/
│   ├── main_window.py
│   ├── style.qss
│   ├── pages/
│   └── widgets/
├── data/                      # IoC cache (auto-created)
└── reports/                   # Exported scan reports (auto-created)
```

---

## Scan Modules

| Module | What it checks |
|---|---|
| **Installed Packages** | All APKs vs known malicious package names |
| **Running Processes** | Active processes vs Pegasus process signatures |
| **Network Connections** | Active TCP connections & DNS cache vs known C2 infrastructure |
| **Filesystem Artifacts** | Common Pegasus file drop paths & hidden files |
| **Logcat Analysis** | System logs for known Pegasus patterns |
| **System Anomalies** | SELinux status, root indicators, device admin |

---

## IoC Sources

- **Amnesty International Tech** — mvt-project/mvt-indicators
- **Citizen Lab** — University of Toronto
- **Lookout Security Intelligence**

---

## Important Limitations

- A clean scan does **NOT** guarantee no infection
- Pegasus evolves continuously — new variants may leave no known artifacts
- Full filesystem scanning may require the device to be rooted
- When in doubt, consult a professional digital forensics expert

---

## Roadmap

- [ ] Live network IoC feed updates (Amnesty STIX2 parsing)
- [ ] APK hash computation & comparison
- [ ] ADB backup extraction & deep analysis
- [ ] Bugreport parser
- [ ] Timeline view of artifacts
- [ ] Automated IoC database versioning
- [ ] Linux support

---

## License
MIT — Open source for the benefit of civil society and press freedom.
