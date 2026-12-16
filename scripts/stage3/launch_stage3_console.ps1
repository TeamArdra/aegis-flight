param(
    [string]$TargetHost = "127.0.0.1",
    [int]$Port = 5760,
    [switch]$Sitl,
    [string]$SignKey = "",
    [double]$NudgeVel = 0.8,
    [double]$NudgeSec = 3.0
)

$ErrorActionPreference = "Stop"
$scriptPath = Join-Path $PSScriptRoot "stage3_all6_competition_console.py"

$cmdArgs = @($scriptPath, "--host", $TargetHost, "--port", "$Port", "--nudge-vel", "$NudgeVel", "--nudge-sec", "$NudgeSec")
if ($Sitl) {
    if ($Port -eq 5760) { $cmdArgs[4] = "14555" }
    $cmdArgs += "--udp"
}
if ($SignKey -ne "") {
    $cmdArgs += @("--sign-key", $SignKey)
}

Write-Host "Launching AegisFlight Stage-3 Competition Console..." -ForegroundColor Cyan
uv run --offline --no-project --with pymavlink python @cmdArgs
