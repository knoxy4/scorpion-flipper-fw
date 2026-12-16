"""Local Scorpion Firmware v3.1 by KNX build configuration for Flipper Zero (fbt)."""

FIRMWARE_ORIGIN = "Scorpion"
DIST_SUFFIX = "scorpion-knx"
COMPACT = 1
DEBUG = 0

# Automatically compile & bundle KNX's complete Scorpion v3.1 Suite (15 apps)
FIRMWARE_APPS["default"] = FIRMWARE_APPS["default"] + [
    "badge_auditor",
    "reader_audit",
    "tx_locator",
    "bug_hunter",
    "tag_emv_view",
    "ir_decoder",
    "badge_deck",
    "scorpion_wedge",
    "scorpion_settings",
    "power_telemetry",
    "picopass",
    "wiegand_sniff",
    "hw_bus_recon",
    "uart_baud_probe",
    "crypto_bench",
]
