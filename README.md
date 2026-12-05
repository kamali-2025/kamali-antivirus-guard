# Python Antivirus Guard — Cyber-SOC Endpoint Defense Console

An endpoint detection, response (EDR), and threat-hunting suite built in Python. Designed around a multi-layered **Defense-in-Depth** pipeline, it combines static cryptographic signatures, YARA-X rules, pre-compiled regex heuristics, Shannon entropy analysis, behavioral ransomware canaries, and C2 network monitoring inside a unified SOC console.

---

## Architecture & 5-Layer Detection Pipeline

```text
Target File ─► [1. Masquerade Check] ─► [2. YARA-X Engine] ─► [3. Single-Pass SHA-256/MD5]
                                                                       │
  [XOR Quarantine Vault] ◄─ [5. Shannon Entropy (>=7.45)] ◄─ [4. Compiled Regex Heuristics]
```

1. **Double-Extension Masquerading Prevention:** Flags disguised executables (e.g., `invoice.pdf.exe`, `photo.jpg.scr`) prior to disk execution.
2. **YARA-X Rule Engine (`yara_scanner.py`):** Scans binaries against custom YARA rules mapped to MITRE ATT&CK tactics with dynamic risk scoring.
3. **Single-Pass Cryptographic Hashing (`engine_v2.py`):** Streams files once in memory to compute SHA-256 and MD5 fingerprints against a cloud-updatable threat feed (`signatures.json`).
4. **Pre-Compiled Heuristic Regex Rules:** Detects obfuscated PowerShell loaders, LOLBins (`certutil`, `bitsadmin`), registry persistence, and shadow-copy deletion.
5. **Shannon Entropy Analysis:** Calculates byte randomness ($0.0 - 8.0$) on risky executables to catch packed, encrypted, or zero-day obfuscated payloads ($\ge 7.45$).

---

## MITRE ATT&CK® Coverage Matrix

| Detection Layer / Module | Observed Behavior | MITRE ATT&CK Technique |
| :--- | :--- | :--- |
| **Masquerade Heuristic** | Double file extensions (`.pdf.exe`, `.docx.scr`) | **T1036.007** — Masquerading: Double File Extension |
| **PowerShell Heuristic** | Encoded command execution (`powershell -enc`) | **T1059.001** — Command & Scripting Interpreter: PowerShell |
| **LOLBin Downloader Rule** | Remote payload transfer via `certutil` / `bitsadmin` | **T1105** — Ingress Tool Transfer |
| **Registry Startup Audit** | Modifications to `CurrentVersion\Run` keys | **T1547.001** — Boot or Logon Autostart Execution |
| **Shadow Copy Heuristic** | Execution of `vssadmin delete shadows` | **T1490** — Inhibit System Recovery |
| **EDR Canary Shield** | Unauthorized modification of decoy canary files | **T1486** — Data Encrypted for Impact |
| **Network & C2 Guard** | Outbound connections to suspicious IPs / C2 ports | **T1071** — Application Layer Protocol |

---

## Key Defensive & Forensic Features

* **XOR-Neutralized Quarantine Vault (`quarantine_vault/`):** Quarantined threats are XOR-encoded on disk so raw malicious binaries cannot accidentally execute, with full forensic metadata tracked in `manifest.json` for safe analyst restoration.
* **Cloud Signature Feed:** Pulls updated hashes and heuristic patterns directly from GitHub with graceful offline fallback.
* **SOC Audit Trail & Reporting:** Logs every detection and quarantine event to `scan_history.csv` and exports structured incident reports (`soc_report.py`).
* **Automated Detection QA (`test_engine.py`):** Includes a `unittest` suite validating all detection layers, false-positive handling, and XOR vault neutralization in `< 0.2s`.

---

## Quick Start & Running Automated Tests

```bash
# 1. Run the automated detection & QA test suite
python test_engine.py

# 2. Launch the Cyber-SOC Desktop Console
python antivirus_gui.py
```
