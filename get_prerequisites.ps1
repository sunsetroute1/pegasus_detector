# Pegasus Detector - Install build prerequisites
# Run from project root: .\get_prerequisites.ps1

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host ""
Write-Host "  Pegasus Detector - Prerequisites" -ForegroundColor Cyan
Write-Host ""

# 1. Python packages
Write-Host "[1/3] Python packages (setuptools, PyQt6, requests, PyInstaller, Pillow) ..."
python -m pip install --quiet "setuptools>=65,<82" PyQt6 requests pyinstaller Pillow
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
Write-Host "      Done." -ForegroundColor Green
Write-Host ""

# 2. Android platform-tools (ADB)
$platformToolsDir = Join-Path $ProjectRoot "platform-tools"
$adbExe = Join-Path $platformToolsDir "adb.exe"
if (-not (Test-Path $adbExe)) {
    Write-Host "[2/3] Downloading Android platform-tools (ADB) ..."
    $zipPath = Join-Path $ProjectRoot "platform-tools.zip"
    Invoke-WebRequest -Uri "https://dl.google.com/android/repository/platform-tools-latest-windows.zip" -OutFile $zipPath -UseBasicParsing
    if (-not (Test-Path $platformToolsDir)) { New-Item -ItemType Directory -Path $platformToolsDir | Out-Null }
    Expand-Archive -Path $zipPath -DestinationPath $ProjectRoot -Force
    $inner = Join-Path $ProjectRoot "platform-tools"
    if ((Test-Path $inner) -and (Test-Path (Join-Path $inner "adb.exe"))) {
        Get-ChildItem (Join-Path $inner "*") | Move-Item -Destination $platformToolsDir -Force -ErrorAction SilentlyContinue
        if (Test-Path (Join-Path $platformToolsDir "platform-tools")) {
            Get-ChildItem (Join-Path $platformToolsDir "platform-tools" "*") | Move-Item -Destination $platformToolsDir -Force
            Remove-Item (Join-Path $platformToolsDir "platform-tools") -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item $zipPath -Force -ErrorAction SilentlyContinue
    Write-Host "      Done. ADB at: $platformToolsDir" -ForegroundColor Green
} else {
    Write-Host "[2/3] Android platform-tools already present at platform-tools\" -ForegroundColor Green
}
Write-Host ""

# 3. NSIS (installer builder)
$makensis = Get-Command makensis -ErrorAction SilentlyContinue
if ($makensis) {
    Write-Host "[3/3] NSIS is on PATH: $($makensis.Source)" -ForegroundColor Green
} else {
    Write-Host "[3/3] NSIS (makensis) is not on PATH." -ForegroundColor Yellow
    $nsisUrl = "https://nsis.sourceforge.io/Download"
    Write-Host "      Install NSIS to build the Windows installer:"
    Write-Host "      $nsisUrl"
    Write-Host "      After installing, add NSIS to PATH or re-open the terminal."
    try {
        Start-Process $nsisUrl
        Write-Host "      Opened download page in browser." -ForegroundColor Cyan
    } catch {}
}
Write-Host ""
Write-Host "  Prerequisites complete. Run build_installer.bat to build." -ForegroundColor Cyan
Write-Host ""
