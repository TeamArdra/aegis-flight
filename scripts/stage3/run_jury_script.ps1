param(
    [Parameter(Position=0)]
    [string]$ScriptPath = "",
    [Parameter(ValueFromRemainingArguments=$true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"
$dropDir = "c:\Users\pozo\Desktop\latest techfest\jury_drop"
New-Item -ItemType Directory -Force -Path $dropDir | Out-Null

if (-not $ScriptPath) {
    $latest = Get-ChildItem -Path $dropDir -File -Filter "*.py" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $latest) {
        Write-Host "Drop any jury .py attack script into: $dropDir" -ForegroundColor Yellow
        Write-Host "Then run: .\run_jury_script.ps1 [optional args...]" -ForegroundColor Yellow
        exit 1
    }
    $ScriptPath = $latest.FullName
}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  AEGISFLIGHT JURY SCRIPT RUNNER" -ForegroundColor White
Write-Host "  Script : $ScriptPath" -ForegroundColor Cyan
Write-Host "  Target : tcp:127.0.0.1:5760 (GCS LR900 Splitter -> Jetson -> Pixhawk)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan

# Quick safety scan before running against a live flying drone
$hits = Select-String -Path $ScriptPath -Pattern "21196|FLIGHTTERMINATION|MAV_CMD_DO_FLIGHTTERMINATION|COMPONENT_ARM_DISARM|rc_channels_override" -SimpleMatch:$false
if ($hits) {
    Write-Host "[SAFETY WARNING] Script contains potentially flight-terminating commands:" -ForegroundColor Red
    $hits | ForEach-Object { Write-Host "  Line $($_.LineNumber): $($_.Line.Trim())" -ForegroundColor Yellow }
} else {
    Write-Host "[SAFETY CHECK] No obvious disarm/flight-termination/RC-override calls found." -ForegroundColor Green
}

$confirm = Read-Host "Press Y to execute against live splitter (tcp:127.0.0.1:5760), or any other key to cancel"
if ($confirm.Trim().ToLower() -ne "y") {
    Write-Host "Cancelled." -ForegroundColor Yellow
    exit 0
}

$env:MAVLINK_CONN = "tcp:127.0.0.1:5760"
$env:MAVLINK_TARGET = "tcp:127.0.0.1:5760"
$env:TARGET_HOST = "127.0.0.1"
$env:TARGET_PORT = "5760"

uv run --offline --python 3.12 --no-project `
    --with pymavlink --with pyserial --with numpy --with pyyaml --with requests `
    python -u $ScriptPath @ExtraArgs
