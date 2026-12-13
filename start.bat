@echo off
REM WhatsApp Recovery Engine v3.0 — Windows 10/11 Launcher
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ==========================================================
echo   WhatsApp Recovery Engine v3.0 — Windows Launcher
echo ==========================================================

if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Creating Python virtual environment...
    py -3 -m venv .venv || python -m venv .venv
)

echo [2/3] Installing runtime dependencies...
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\pip.exe install -r requirements.txt

echo [3/3] Initializing synthetic sample data and starting dashboard...
.venv\Scripts\python.exe main.py init-sample
.venv\Scripts\python.exe main.py serve --host 127.0.0.1 --port 8000
endlocal
