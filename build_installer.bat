@echo off
:: ═══════════════════════════════════════════════════════════════
:: Pegasus Detector — Full Build Script
:: Runs PyInstaller to bundle the app, then NSIS to create installer
::
:: Prerequisites (must be installed and on PATH):
::   - Python 3.10+ with PyQt6, requests, pyinstaller
::   - NSIS 3.x  (https://nsis.sourceforge.io)
::   - UPX (optional, for smaller exe) (https://upx.github.io)
::
:: Run this from the root pegasus_detector\ folder:
::   build_installer.bat
:: ═══════════════════════════════════════════════════════════════

setlocal EnableDelayedExpansion
set "ROOT=%~dp0"
set "DIST=%ROOT%dist"
set "BUILD=%ROOT%build"

echo.
echo  ╔══════════════════════════════════════════╗
echo  ║   PEGASUS DETECTOR — BUILD SYSTEM        ║
echo  ╚══════════════════════════════════════════╝
echo.

:: ── Step 0a: Generate installer assets if missing ─────────────────
if not exist "assets\icon.ico" (
    echo  Generating icon and installer artwork...
    pip install Pillow --quiet 2>nul
    python assets\generate_assets.py
)
if not exist "assets\installer_banner.bmp" (
    python assets\generate_assets.py 2>nul
)
if not exist "assets\installer_header.bmp" (
    python assets\generate_assets.py 2>nul
)

:: ── Step 0: Check prerequisites ─────────────────────────────────
echo [0/4] Checking prerequisites...

python --version >nul 2>&1
if errorlevel 1 (
    echo  ERROR: Python missing. Install from https://python.org
    pause & exit /b 1
)

python -m PyInstaller --version >nul 2>&1
if errorlevel 1 (
    echo  Installing PyInstaller...
    pip install pyinstaller
    if errorlevel 1 (
        echo  ERROR: Failed to install PyInstaller.
        pause & exit /b 1
    )
)

where makensis >nul 2>&1
if errorlevel 1 (
    echo.
    echo  WARNING: NSIS ^(makensis^) absent from PATH.
    echo  Install from: https://nsis.sourceforge.io/Download
    echo  After installing, re-run this script to build the installer.
    echo  Continuing with PyInstaller bundle only...
    echo.
    set "SKIP_NSIS=1"
) else (
    set "SKIP_NSIS=0"
)

echo  Prerequisites OK.
echo.

:: ── Step 1: Install Python dependencies ─────────────────────────
echo [1/4] Installing Python dependencies...
pip install "setuptools>=65,<82" PyQt6 requests pyinstaller --quiet
if errorlevel 1 (
    echo  ERROR: Failed to install dependencies.
    pause & exit /b 1
)
echo  Dependencies installed.
echo.

:: ── Step 2: Clean previous build ────────────────────────────────
echo [2/4] Cleaning previous build...
if exist "%DIST%"  rmdir /s /q "%DIST%"
if exist "%BUILD%" rmdir /s /q "%BUILD%"
mkdir "%DIST%"
echo  Clean done.
echo.

:: ── Step 3: PyInstaller — bundle app into single .exe ────────────
echo [3/4] Running PyInstaller...
echo  This may take 1-3 minutes...
echo.

python -m PyInstaller ^
    --noconfirm ^
    --onefile ^
    --windowed ^
    --name "PegasusDetector" ^
    --icon "assets\icon.ico" ^
    --version-file "installer\version_info.txt" ^
    --add-data "ui\style.qss;ui" ^
    --hidden-import PyQt6.QtCore ^
    --hidden-import PyQt6.QtGui ^
    --hidden-import PyQt6.QtWidgets ^
    --hidden-import PyQt6.sip ^
    --hidden-import requests ^
    --exclude-module matplotlib ^
    --exclude-module numpy ^
    --exclude-module pandas ^
    --exclude-module tkinter ^
    --distpath "%DIST%" ^
    --workpath "%BUILD%" ^
    main.py

if errorlevel 1 (
    echo.
    echo  ERROR: PyInstaller failed. Check output above.
    pause & exit /b 1
)

:: Copy README to dist
copy /y "README.md" "%DIST%\README.md" >nul

echo.
echo  PyInstaller build complete: %DIST%\PegasusDetector.exe
echo.

:: ── Step 3b: Copy ADB platform-tools if present ─────────────────
if exist "platform-tools\" (
    echo  Copying ADB platform-tools...
    xcopy /e /i /q "platform-tools" "%DIST%\platform-tools"
    echo  ADB tools copied.
) else (
    echo  NOTE: platform-tools\ missing. ADB will be omitted from installer.
    echo  Download from: https://developer.android.com/studio/releases/platform-tools
    echo  Extract to platform-tools\ next to this script, then rebuild.
    echo.
    mkdir "%DIST%\platform-tools"
    echo Download ADB from: https://developer.android.com/studio/releases/platform-tools > "%DIST%\platform-tools\README_ADB.txt"
    echo Extract adb.exe, AdbWinApi.dll, AdbWinUsbApi.dll into this folder. >> "%DIST%\platform-tools\README_ADB.txt"
)

:: ── Step 4: NSIS — build installer ──────────────────────────────
if "%SKIP_NSIS%"=="1" (
    echo [4/4] Skipping NSIS ^(missing^).
    echo  To build the installer later, install NSIS and run:
    echo    makensis installer\pegasus_detector.nsi
    goto done
)

echo [4/4] Running NSIS to build installer...
echo.

makensis /V2 "installer\pegasus_detector.nsi"

if errorlevel 1 (
    echo.
    echo  ERROR: NSIS build failed. Check output above.
    pause & exit /b 1
)

echo.
echo  ✓ Installer created: PegasusDetector_Setup_1.0.0.exe
echo.

:done
echo ═══════════════════════════════════════════════════════════
echo  BUILD COMPLETE
echo.
echo  Output files:
echo    dist\PegasusDetector.exe          (standalone app)
if "%SKIP_NSIS%"=="0" (
echo    PegasusDetector_Setup_1.0.0.exe   (installer)
)
echo.
echo  To test the app directly:
echo    dist\PegasusDetector.exe
echo ═══════════════════════════════════════════════════════════
echo.
pause
