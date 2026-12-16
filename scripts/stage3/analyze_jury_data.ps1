param(
    [Parameter(Position=0)]
    [string]$File = "",
    [switch]$NoDashboard
)

$ErrorActionPreference = "Stop"
$root = "c:\Users\pozo\Desktop\latest techfest"
$dropDir = "$root\jury_drop"
$reportDir = "$dropDir\reports"
$script = "$root\analyze_jury_data.py"
$repo = "$root\aegis-flight"

New-Item -ItemType Directory -Force -Path $reportDir | Out-Null

if (-not $File) {
    $latest = Get-ChildItem -Path $dropDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension.ToLower() -in @(".tlog", ".ulg", ".bin", ".csv") } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $latest) {
        Write-Host "Drop any jury .tlog / .ulg / .bin / .csv file into: $dropDir" -ForegroundColor Yellow
        Write-Host "Then run: .\analyze_jury_data.ps1" -ForegroundColor Yellow
        exit 1
    }
    $File = $latest.FullName
}

$baseName = [System.IO.Path]::GetFileNameWithoutExtension($File)
$jsonOut = Join-Path $reportDir "${baseName}_aegis_report.json"

Write-Host "[AegisFlight] Analyzing $File ..." -ForegroundColor Cyan
uv run --offline --python 3.12 --no-project `
    --with pymavlink --with pyyaml --with numpy --with "scikit-learn==1.6.1" --with joblib --with pydantic `
    python $script $File --json-out $jsonOut

if ((-not $NoDashboard) -and ([System.IO.Path]::GetExtension($File).ToLower() -eq ".tlog")) {
    Write-Host "[AegisFlight] Opening Replay Frontend on http://127.0.0.1:8001 (Live drone stays on :8000)..." -ForegroundColor Green
    Start-Process "http://127.0.0.1:8001"
    Set-Location $repo
    $env:PYTHONPATH = "src"
    uv run --offline --python 3.12 --no-project `
        --with fastapi --with uvicorn --with websockets --with pymavlink --with pyyaml --with numpy --with "scikit-learn==1.6.1" --with joblib --with pydantic --with pyserial `
        python -m aegisflight.cli.main serve --source replay --tlog $File --config-dir configs/ardupilot_copter --defense-mode advisory --host 127.0.0.1 --port 8001
}
