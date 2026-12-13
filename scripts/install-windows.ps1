# WhatsApp Recovery Engine v3.0 — Windows PowerShell Clean Installer
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  WhatsApp Recovery Engine v3.0 — Windows Setup           " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "[1/4] Creating virtual environment (.venv)..."
    python -m venv .venv
}

Write-Host "[2/4] Installing runtime dependencies..."
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -r requirements.txt

Write-Host "[3/4] Initializing sample data & running security audit..."
.\.venv\Scripts\python.exe main.py init-sample
.\.venv\Scripts\python.exe main.py security-audit --strict | Out-Null

Write-Host "[4/4] Setup complete! Start the dashboard with:" -ForegroundColor Green
Write-Host "  .\.venv\Scripts\python.exe main.py serve --host 127.0.0.1 --port 8000"
