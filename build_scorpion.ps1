<#
.SYNOPSIS
    Build or directly USB-flash Scorpion Firmware v3.1 by KNX for Flipper Zero.
.PARAMETER Action
    'build' (default) compiles firmware + all 15 Scorpion FAP apps + QoL patches + 4 animations + .tgz bundle.
    'flash' compiles and flashes directly to a connected Flipper Zero over USB (flash_usb_full).
    'faps'  fast-rebuilds only the custom Scorpion FAP apps.
#>
param(
    [ValidateSet("build", "flash", "faps")]
    [string]$Action = "build"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

switch ($Action) {
    "build" {
        Write-Host ">>> Building Scorpion Firmware v3.1 by KNX (updater_package)..." -ForegroundColor Yellow
        & .\fbt.cmd -j 4 updater_package
    }
    "flash" {
        Write-Host ">>> Building & Flashing Scorpion Firmware v3.1 by KNX via USB..." -ForegroundColor Yellow
        & .\fbt.cmd -j 4 flash_usb_full
    }
    "faps" {
        Write-Host ">>> Fast-building Scorpion v3.1 custom FAP suite..." -ForegroundColor Yellow
        & .\fbt.cmd -j 4 fap_badge_auditor fap_reader_audit fap_tx_locator fap_bug_hunter fap_tag_emv_view fap_ir_decoder fap_badge_deck fap_scorpion_wedge fap_scorpion_settings fap_power_telemetry fap_picopass fap_wiegand_sniff fap_hw_bus_recon fap_uart_baud_probe fap_crypto_bench
    }
}

if ($LASTEXITCODE -ne 0) {
    throw "fbt exited with code $LASTEXITCODE"
}
Write-Host ">>> Scorpion Firmware v3.1 by KNX ($Action) succeeded!" -ForegroundColor Green
