# 🛡️ Kamali Antivirus Guard — Cyber-SOC Console v4.2

**Created by Dr. Alireza Kamali Dehkordi** | *Cybersecurity Analyst (CompTIA Security+ SY0-701), Computational Biologist & Python Developer*

[![Python 3.10+](https://shields.io)](https://python.org)
[![Platform](https://shields.io)](#)
[![Release](https://shields.io)](https://github.com)
[![Security+](https://shields.io)](#)

**Kamali Antivirus Guard** is a modular, multi-layered endpoint detection and response (EDR) and Security Operations Center (SOC) desktop console built in Python. It combines static cryptographic signature matching, Shannon entropy analysis, YARA heuristic rule scanning, ransomware canary tripwires, active C2 network monitoring, and real-time voice alerts in a unified interface.

---

## ✨ What's New in v4.2
- **🔊 Real-Time SOC Voice Alerts:** Integrated single-channel Windows Speech Synthesis (`System.Speech`) that verbally announces critical quarantine events, EDR canary triggers, and audit milestones—with a one-click **`Voice Alerts: ON/OFF`** toolbar toggle.
- **⚡ One-Click Quick System Audit:** Performs an immediate coordinated security sweep across **Windows Startup persistence locations**, **active external C2 network connections**, and **EDR canary tripwires**.
- **📦 Standalone Single-File Executable (`KamaliAntivirusGuard.exe`):** Self-contained Windows binary bundled with custom iconography, YARA rules, and signature databases—no Python installation required.

---

## 🏗️ Modular Architecture

| Module | Component | Core Capabilities |
| :--- | :--- | :--- |
| **`antivirus_gui.py`** | Cyber-SOC Console UI | Real-time CPU/RAM/network telemetry bar, scheduled background scans, Deep File Inspector, Quarantine Vault manager, and SOC voice alerts. |
| **`engine_v2.py`** | Enterprise Scanner Engine | SHA-256 signature verification, Shannon entropy payload detection (packed/encrypted malware), double-extension masquerade detection, and XOR-encrypted quarantine neutralization. |
| **`edr_shield.py`** | Behavioral EDR Shield | Deploys hidden ransomware canary files across user directories and monitors process behavior to neutralize unauthorized encryption activity. |
| **`yara_scanner.py`** | YARA Heuristic Engine | Evaluates custom `.yar` rules against files, scripts, and binaries to catch obfuscated PowerShell and suspicious API patterns (with native Python fallback when `yara-python` is not installed). |
| **`net_c2_guard.py`** | Network & C2 Guard | Audits live TCP/UDP sockets, filters private vs. public endpoints, cross-references C2 threat feeds, and blocks malicious IPs via Windows Firewall. |
| **`threat_intel.py`** | Threat Intelligence Lookup | Queries cryptographic file hashes and external IP indicators for rapid SOC triage. |
| **`vpn_hopper.py`** | Multi-Hop Controller | Verifies public IP exposure and manages WireGuard multi-hop server rotation. |
| **`soc_report.py`** | SOC Compliance & Reporting | Exports structured incident logs and scan histories (`scan_history.csv` / JSON reports) for audit documentation. |
| **`test_engine.py`** | Automated Test Suite | `unittest` verification suite validating clean files, EICAR signatures, double extensions, PowerShell heuristics, high-entropy payloads, and XOR quarantine restore. |

---

## 🚀 Quick Start

### Option 1: Standalone Windows Executable (Recommended)
1. Download **`KamaliAntivirusGuard.exe`** from the [Releases](https://github.com) page.
2. Double-click **`KamaliAntivirusGuard.exe`** to launch the **Cyber-SOC Console v4.2**.

### Option 2: Run from Python Source
```bash
git clone https://github.com
cd kamali-antivirus-guard
pip install psutil pillow
python test_engine.py
python antivirus_gui.py
```
*(Note: `yara-python` is optional—`yara_scanner.py` automatically uses its built-in rule parser on Python 3.14+ where C++ build tools are not installed.)*

---

## 🧪 Safe Testing & Verification
Use the built-in **`Create Test Threat`** button inside the console (or run `python test_engine.py`) to safely verify signature detection, heuristic alerts, voice notifications, and XOR quarantine restoration using standard harmless test strings (such as EICAR) without affecting system files.

> **Disclaimer:** *Kamali Antivirus Guard is an educational and SOC research tool. Keep built-in operating system protections (such as Microsoft Defender) enabled alongside this console.*

---

## 🔗 Author & Portfolio
- **Portfolio:** [kamali-2025.github.io](https://github.io)
- **GitHub:** [@kamali-2025](https://github.com)
- **YouTube:** [Science & Molecular Biology Channel](https://youtube.com)
