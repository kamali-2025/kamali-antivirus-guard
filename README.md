# KamaliAntivirusGuard — Cyber-SOC Antivirus & Phishing Defense Suite

**Created by Dr. Alireza Kamali Dehkordi**

A lightweight Windows Cyber-SOC desktop antivirus and endpoint defense suite built in Python, featuring real-time Watchdog monitoring, YARA & signature scanning, MITRE ATT&CK behavioral tagging, Network/C2 protection, and an integrated offline **URL & Phishing Shield**.

🌐 **Live Web URL Inspector:** [Launch Browser URL & Phishing Analyzer](https://kamali-2025.github.io/kamali-antivirus-guard/)

---

## Key Capabilities

- **Integrated URL & Phishing Shield (`url_inspector.py` + `antivirus_gui.py`):**
  - Calculates a **0–100 Phishing & Malware Risk Score** offline without connecting to suspicious links.
  - Isolates the **true root domain** from deceptive subdomains (`paypal.com.verify-login.xyz`).
  - Automatically normalizes **defanged links** (`hxxp://`, `hxxps://`, `[.]`, `[@]`).
  - Detects **Punycode / IDN homograph attacks** (`xn--`), raw IP hosts, `@` redirect masking, URL shorteners, and high-risk TLDs.
  - Flags direct dangerous downloads for Windows (`.exe`, `.msi`, `.bat`, `.ps1`, `.scr`) and iOS (`.mobileconfig`, `.ipa`).
- **Real-Time Endpoint & SOC Protection (`antivirus_gui.py`, `edr_shield.py`, `engine_v2.py`):**
  - Continuous Downloads & USB Watchdog monitoring with automatic quarantine.
  - YARA rule scanning (`yara_scanner.py`) and Smart Risk Scoring with MITRE ATT&CK mapping.
  - Network & Command-and-Control (C2) Guard (`net_c2_guard.py`) plus Server/VPN Hopper (`vpn_hopper.py`).
  - Spoken SOC Voice Alerts and System Tray background protection.
- **Standalone Browser URL Analyzer (`index.html`):**
  - 100% client-side web application hosted on GitHub Pages for instant URL inspection on Windows PC, Mac, iPhone, or Android.
- **Phishing & Malware Explainer Video (`phishing_explainer.mp4`):**
  - Narrated 5-scene visual walkthrough demonstrating phishing URL anatomy, credential harvesting vs. device takeover traps, and practical defense habits.

---

## Quick Start

### 1. Run the Desktop Cyber-SOC Suite (Windows)
```bash
pythonw.exe antivirus_gui.py
