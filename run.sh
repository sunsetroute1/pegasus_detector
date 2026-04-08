#!/usr/bin/env bash
# Pegasus Detector — quick launch on Linux / macOS
set -e
cd "$(dirname "$0")"

if ! command -v python3 &>/dev/null; then
  echo "ERROR: python3 not found. Install Python 3.10+."
  exit 1
fi

if ! python3 -c "import PyQt6" 2>/dev/null; then
  echo "Installing PyQt6, requests, and PyYAML (first run only)..."
  python3 -m pip install -q PyQt6 requests PyYAML
fi

if ! python3 -c "import yaml" 2>/dev/null; then
  python3 -m pip install -q PyYAML
fi

exec python3 main.py
