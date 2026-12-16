# One-click Stage-3 Live GCS Launcher: LR900 Splitter (COM3 -> TCP:5760 + UDP:14552) + AegisFlight Dashboard (:8000)
param(
    [string]$ComPort = "COM3",
    [int]$Baud = 115200
)

$ErrorActionPreference = "Stop"
$root = "c:\Users\pozo\Desktop\latest techfest"
$repo = "$root\aegis-flight"
$cfg = "C:\Users\pozo\.gemini\antigravity\brain\8631e793-3c5f-42d4-b4ed-db96bfdeb2db\scratch\bench_ml_config"
$db = "$root\live_flight_gcs_latest.sqlite"

Write-Host "[1/2] Starting GCS LR900 Splitter ($ComPort@$Baud -> TCP 127.0.0.1:5760 + UDP 127.0.0.1:14552)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList @(
    "-NoExit", "-Command",
    "uv run --offline --no-project --with pyserial python -u `"$root\gcs_lr900_splitter.py`" --port $ComPort --baud $Baud --tcp-port 5760 --aegis-port 14552"
)

Start-Sleep -Seconds 2
Write-Host "[2/2] Starting AegisFlight Dashboard (http://127.0.0.1:8000 | JETSON Live + ML ONLINE)..." -ForegroundColor Green
Set-Location $repo
$env:PYTHONPATH = "src"
uv run --offline --python 3.12 --no-project `
    --with fastapi --with uvicorn --with websockets --with pymavlink --with pyyaml --with numpy --with "scikit-learn==1.6.1" --with joblib --with pydantic --with pyserial `
    python -m aegisflight.cli.main serve --source udp --udp-port 14552 --config-dir $cfg --defense-mode advisory --db $db --host 127.0.0.1 --port 8000
