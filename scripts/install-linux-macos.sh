#!/usr/bin/env bash
# WhatsApp Recovery Engine v3.0 — Linux & macOS Clean Installer
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PYTHON_BIN="${PYTHON_BIN:-python3}"
echo "=========================================================="
echo "  WhatsApp Recovery Engine v3.0 — Linux/macOS Setup       "
echo "=========================================================="

"${PYTHON_BIN}" -c "import sys; assert sys.version_info >= (3, 11), 'Python 3.11+ is required'"

if [ ! -d ".venv" ]; then
  echo "[1/4] Creating virtual environment (.venv)..."
  "${PYTHON_BIN}" -m venv .venv
fi

echo "[2/4] Installing runtime dependencies..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

echo "[3/4] Initializing synthetic sample data & running security posture check..."
.venv/bin/python main.py init-sample
.venv/bin/python main.py security-audit --strict > /dev/null

echo "[4/4] Setup complete! Start the dashboard with:"
echo "  .venv/bin/python main.py serve --host 127.0.0.1 --port 8000"
