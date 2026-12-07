"""Canned, invented electronic-parts data for the search_parts and get_part tools.

Not SiliconExpert's (or anyone's) real API or catalogue: manufacturers and part numbers are made up ("MOCK-" prefix).
This module defines no TOOL, so the registry skips it.
"""

PARTS = [
    {"part_number": "MOCK-LDO-3V3-100", "manufacturer": "Example Semiconductor (fictional)", "category": "Voltage regulator",
     "description": "Low-dropout linear regulator, 3.3 V, 100 mA", "package": "SOT-23-5", "lifecycle": "Active",
     "rohs": True, "parameters": {"output_voltage": "3.3 V", "output_current": "100 mA", "dropout": "150 mV"}},
    {"part_number": "MOCK-LDO-1V8-300", "manufacturer": "Example Semiconductor (fictional)", "category": "Voltage regulator",
     "description": "Low-dropout linear regulator, 1.8 V, 300 mA", "package": "DFN-6", "lifecycle": "NRND",
     "rohs": True, "parameters": {"output_voltage": "1.8 V", "output_current": "300 mA", "dropout": "200 mV"}},
    {"part_number": "MOCK-MCU-M0-64K", "manufacturer": "Placeholder Micro (fictional)", "category": "Microcontroller",
     "description": "32-bit Arm Cortex-M0 class microcontroller, 64 KB flash, 8 KB RAM", "package": "QFN-32",
     "lifecycle": "Active", "rohs": True, "parameters": {"core": "Cortex-M0", "flash": "64 KB", "ram": "8 KB"}},
    {"part_number": "MOCK-OPA-RR-2CH", "manufacturer": "Placeholder Micro (fictional)", "category": "Operational amplifier",
     "description": "Dual rail-to-rail operational amplifier, 10 MHz", "package": "SOIC-8", "lifecycle": "Obsolete",
     "rohs": False, "parameters": {"channels": "2", "gbw": "10 MHz", "supply": "1.8-5.5 V"}},
    {"part_number": "MOCK-CAP-100N-0402", "manufacturer": "Sample Passives (fictional)", "category": "Capacitor",
     "description": "Ceramic capacitor, 100 nF, 16 V, X7R", "package": "0402", "lifecycle": "Active",
     "rohs": True, "parameters": {"capacitance": "100 nF", "voltage": "16 V", "dielectric": "X7R"}},
    {"part_number": "MOCK-RES-10K-0603", "manufacturer": "Sample Passives (fictional)", "category": "Resistor",
     "description": "Thick-film resistor, 10 kOhm, 1 %, 0.1 W", "package": "0603", "lifecycle": "Active",
     "rohs": True, "parameters": {"resistance": "10 kOhm", "tolerance": "1 %", "power": "0.1 W"}},
]

BY_NUMBER = {p["part_number"].upper(): p for p in PARTS}
NOTICE = "Invented demo data from a mock server; not a real parts database."
