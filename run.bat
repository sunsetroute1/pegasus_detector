@echo off
:: ═══════════════════════════════════════════════════════════════
:: Pegasus Detector — Quick Launch Script
:: Installs dependencies if needed, then runs the app
:: ═══════════════════════════════════════════════════════════════

echo.
echo  Starting Pegasus Detector...
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo  ERROR: Python not found.
    echo  Please install Python 3.10+ from https://python.org
    echo  Make sure to check "Add Python to PATH" during installation.
    echo.
    pause
    exit /b 1
)

:: Install deps if not present
python -c "import PyQt6" >nul 2>&1
if errorlevel 1 (
    echo  Installing required packages ^(first run only^)...
    pip install PyQt6 requests PyYAML --quiet
    if errorlevel 1 (
        echo  ERROR: Failed to install packages.
        pause & exit /b 1
    )
    echo  Done.
    echo.
)

python -c "import yaml" >nul 2>&1
if errorlevel 1 (
    echo  Installing PyYAML ^(IoC index^)...
    pip install PyYAML --quiet
)

:: Launch app
python "%~dp0main.py"
