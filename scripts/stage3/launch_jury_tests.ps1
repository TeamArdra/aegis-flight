# Interactive 1-Key Launcher for Organizer-Style Gentle QA Test Scripts (Manual Execution Only)
$ErrorActionPreference = "Stop"
$dir = "c:\Users\pozo\Desktop\latest techfest\jury_drop\test_suite"

$scripts = @{
    "1" = @{ Name = "SET_MODE (msgid=11) LOITER/BRAKE Toggle (3.5 s)"; File = "$dir\jury_test_1_mode_oscillation.py" }
    "2" = @{ Name = "Stealth Slow Eastward GPS Creep 0->5 m (CUSUM, 8 s, vz=0)"; File = "$dir\jury_test_2_slow_gps_creep.py" }
    "3" = @{ Name = "Cross-Msg Battery (+1.6V) + VFR Heading/Alt Spoof (5 s)"; File = "$dir\jury_test_3_baro_battery_spoof.py" }
    "4" = @{ Name = "Non-Heartbeat Mixed-Msg DoS Flood (55 Hz, 4 s)"; File = "$dir\jury_test_4_mixed_msg_flood.py" }
    "5" = @{ Name = "Semantic Firewall Param Tamper (FS_GCS_ENABLE / WP_SPD)"; File = "$dir\jury_test_5_semantic_param_probe.py" }
    "6" = @{ Name = "Composite Dual-Vector (Telemetry Bias + Rogue SysID Seq Gaps)"; File = "$dir\jury_test_6_composite_dual_vector.py" }
}

while ($true) {
    Write-Host ""
    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host "  AEGISFLIGHT ORGANIZER-STYLE QA TEST SUITE  (127.0.0.1:5760 Loopback)" -ForegroundColor White
    Write-Host "========================================================================" -ForegroundColor Cyan
    foreach ($k in ($scripts.Keys | Sort-Object)) {
        Write-Host ("  [{0}] {1}" -f $k, $scripts[$k].Name) -ForegroundColor Yellow
    }
    Write-Host "  [q] Quit" -ForegroundColor Gray
    Write-Host "========================================================================" -ForegroundColor Cyan
    $choice = (Read-Host "Press 1-6 to run manually, or q to quit").Trim().ToLower()
    if ($choice -eq "q") { break }
    if ($scripts.ContainsKey($choice)) {
        uv run --offline --python 3.12 --no-project --with pymavlink python -u $scripts[$choice].File
    }
}
