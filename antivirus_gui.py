# ==========================================
# Python Antivirus Guard
# Created by: Dr. Alireza Kamali Dehkordi
# ==========================================
import math
from yara_scanner import YaraRuleEngine
from engine_v2 import EnterpriseScannerEngine, xor_bytes
ENGINE_V2 = EnterpriseScannerEngine()
from threat_intel import compute_sha256, lookup_threat_intel
from vpn_hopper import MultiHopController
from soc_report import export_soc_reports
from edr_shield import BehavioralEDRShield
from net_c2_guard import NetworkC2Monitor
from url_inspector import inspect_url, decode_qr_image, inspect_email_file


VPN_HOPPER = MultiHopController()

import winreg
import csv
from datetime import datetime
import hashlib
import json
import os
import re
import shutil
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

import sys
import urllib.request
import subprocess
APP_DIR = os.path.dirname(
    os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)
)
SIGNATURES_FILE = os.path.join(APP_DIR, "signatures.json")
QUARANTINE_DIR = os.path.join(APP_DIR, "quarantine_vault")
MANIFEST_FILE = os.path.join(QUARANTINE_DIR, "manifest.json")
LOG_FILE = os.path.join(APP_DIR, "scan_history.csv")

# Replace with your own GitHub Raw / Gist JSON URL whenever you want live cloud updates
UPDATE_URL = "https://raw.githubusercontent.com/kamali-2025/kamali-antivirus-guard/refs/heads/main/signatures.json"



def update_signatures_online():
    return ENGINE_V2.update_signatures_online()

def _legacy_update_signatures_online():
    db = load_signatures()
    try:
        req = urllib.request.Request(
            UPDATE_URL, headers={"User-Agent": "PythonAntivirusGuard/1.0"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            remote_db = json.loads(resp.read().decode("utf-8"))

        db.setdefault("hashes", {}).update(remote_db.get("hashes", {}))
        db.setdefault("heuristics", {}).update(remote_db.get("heuristics", {}))
        db["version"] = remote_db.get("version", db.get("version", "1.0"))

        with open(SIGNATURES_FILE, "w", encoding="utf-8") as f:
            json.dump(db, f, indent=4)
        return True, f"Updated to v{db['version']} ({len(db['hashes'])} hashes, {len(db['heuristics'])} rules)"
    except Exception:
        return False, f"Offline/Local mode ({len(db.get('hashes', {}))} hashes, {len(db.get('heuristics', {}))} rules active)"



def load_signatures():
    default_db = {
        "hashes": {
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File"
        },
        "heuristics": {
            "Suspicious PowerShell Execution": "powershell.*-enc",
            "Dangerous System Eval": "eval\\s*\\(\\s*base64_decode",
            "Unauthorized Shadow Copy Deletion": "vssadmin\\s+delete\\s+shadows",
        },
    }
    if not os.path.exists(SIGNATURES_FILE):
        with open(SIGNATURES_FILE, "w", encoding="utf-8") as f:
            json.dump(default_db, f, indent=4)
        return default_db

    with open(SIGNATURES_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def log_event(file_path, detection_type, threat_name, action):
    file_exists = os.path.isfile(LOG_FILE)
    with open(LOG_FILE, mode="a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(
                ["Timestamp", "File Path", "Detection Type", "Threat Name", "Action"]
            )
        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            file_path,
            detection_type,
            threat_name,
            action,
        ])


def load_manifest():
    if os.path.exists(MANIFEST_FILE):
        with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_manifest(manifest):
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=4)


def quarantine_file(file_path, detection_type, threat_name):
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    filename = os.path.basename(file_path)
    quarantined_name = f"{filename}.quarantined"
    quarantined_path = os.path.join(QUARANTINE_DIR, quarantined_name)

    counter = 1
    while os.path.exists(quarantined_path):
        quarantined_name = f"{filename}_{counter}.quarantined"
        quarantined_path = os.path.join(QUARANTINE_DIR, quarantined_name)
        counter += 1

    original_abs_path = os.path.abspath(file_path)
    shutil.move(file_path, quarantined_path)

    manifest = load_manifest()
    manifest[quarantined_name] = {
        "original_path": original_abs_path,
        "threat": threat_name,
        "quarined_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    save_manifest(manifest)
    log_event(original_abs_path, detection_type, threat_name, "Quarantined")
    return quarantined_name


def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()
YARA_ENGINE = YaraRuleEngine()


def scan_single_file(file_path, db):
    return ENGINE_V2.scan_single_file(file_path)

def _legacy_scan_single_file(file_path, db):


    try:
        fname_lower = os.path.basename(file_path).lower()
        if re.search(r"\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|mp4|txt|zip)\.(exe|scr|bat|cmd|vbs|ps1|js|hta|pif)$", fname_lower):
            reason = "Double-Extension Masquerading Attack"
            q_name = quarantine_file(file_path, "ZeroDay-Heuristic", reason)
            return f"[ALERT - MASQUERADE] {file_path} ({reason}) -> {q_name}"
        yara_res = YARA_ENGINE.scan_file(file_path)
        if yara_res["matched"]:
            top = yara_res["matches"][0]
            label = f"YARA:{top['rule']} [{top['mitre']}] (Risk +{yara_res['risk_boost']})"
            q_name = quarantine_file(file_path, "YARA-X", label)
            return f"[ALERT - YARA-X] {file_path} ({label}) -> {q_name}"


        file_hash = calculate_sha256(file_path)
        if file_hash in db["hashes"]:
            threat = db["hashes"][file_hash]
            q_name = quarantine_file(file_path, "Signature", threat)
            return f"[ALERT - SIGNATURE] {file_path} ({threat}) -> {q_name}"
        with open(file_path, "rb") as f:
            content = f.read(1024 * 1024)
        all_rules = {
            "Suspicious Downloader (certutil/bitsadmin)": r"(certutil\s+-urlcache|bitsadmin\s+transfer|Invoke-WebRequest.*-OutFile)",
            "Registry Persistence Tampering": r"CurrentVersion\\Run",
            "Scheduled Task Persistence": r"schtasks\s+/create",
            "Windows Defender Tampering": r"(Set-MpPreference\s+-DisableRealtimeMonitoring|sc\s+stop\s+WinDefend)",
        }
        all_rules.update(db.get("heuristics", {}))
        for rule_name, pattern_str in all_rules.items():
            if re.search(pattern_str.encode("utf-8"), content, re.IGNORECASE):
                q_name = quarantine_file(file_path, "Heuristic", rule_name)
                return f"[ALERT - HEURISTIC] {file_path} ({rule_name}) -> {q_name}"
        risky_exts = (".exe", ".dll", ".bat", ".ps1", ".vbs", ".scr", ".cmd", ".hta")
        if fname_lower.endswith(risky_exts) and not any(k  in fname_lower for k in ("setup", "install", "update", "python")):
            entropy = calculate_entropy(file_path)
            if entropy >= 7.45:
                reason = f"High Entropy / Packed Payload ({entropy}/8.0)"
                q_name = quarantine_file(file_path, "ZeroDay-Entropy", reason)
                return f"[ALERT - ENTROPY]{file_path} ({reason}) -> {q_name}"
    except (PermissionError, FileNotFoundError, OSError):
        pass
    return None




def calculate_entropy(file_path):

    """Calculates Shannon entropy (0 to 8). High values (>7.2) indicate packed or encrypted files."""
    try:
        with open(file_path, "rb") as f:
            data = f.read(1024 * 512)  # Read first 512 KB for speed
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        for byte_val in range(256):
            count = data.count(byte_val)
            if count > 0:
                p_x = count / length
                entropy -= p_x * math.log2(p_x)
        return round(entropy, 2)
    except OSError:
        return 0.0


def audit_windows_startup():
    """Reads Windows 11 Current User Startup Registry entries."""
    startup_items = []
    reg_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path, 0, winreg.KEY_READ) as key:
            index = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, index)
                    startup_items.append(f"{name} -> {value}")
                    index += 1
                except OSError:
                    break
    except OSError as e:
        startup_items.append(f"Could not read registry: {e}")
    return startup_items

class AntivirusGUI:
    def run_startup_audit(self):
        self.log_ui("--- Windows 11 Startup Registry Audit ---")
        items = audit_windows_startup()
        if not items:
            self.log_ui("No user startup registry entries found.")
        for item in items:
            self.log_ui(f"[STARTUP] {item}")

    def __init__(self, root):
        self.root = root
        self.root.title("Python Antivirus Guard - Created by Dr. Alireza Kamali Dehkordi")
        self.root.after(500, self._setup_system_tray)
        self.root.geometry("1140x650")

        
        self.root.configure(bg="#000000")
        try: self.root.iconbitmap("antivirus_icon.ico")
        except Exception: pass
        hdr = tk.Frame(root, bg="#1e293b", pady=8)
        hdr.pack(fill=tk.X)
        tk.Label(hdr, text="PYTHON ANTIVIRUS GUARD  //  CYBER-SOC CONSOLE v4.2", bg="#1e293b", fg="#38bdf8", font=("Consolas", 12, "bold")).pack(side=tk.LEFT, padx=14)
        tk.Label(hdr, text="Dr. Alireza Kamali Dehkordi", bg="#1e293b", fg="#94a3b8", font=("Consolas", 9)).pack(side=tk.RIGHT, padx=14)
        self.scanned_count = 0
        self.threat_count = 0
        stats = tk.Frame(root, bg="#000000", pady=6)
        stats.pack(fill=tk.X, padx=10)
        self.stat_scanned = tk.StringVar(value="FILES SCANNED: 0")
        self.stat_threats = tk.StringVar(value="THREATS BLOCKED: 0")
        self.stat_blocked = self.stat_threats
        self.last_edr_pid = None
        url_bar = tk.Frame(root, bg="#1e293b", pady=6)
        url_bar.pack(fill=tk.X, padx=10, pady=(0, 6))
        tk.Label(url_bar, text="URL SHIELD:", bg="#1e293b", fg="#38bdf8", font=("Consolas", 10, "bold")).pack(side=tk.LEFT, padx=(10, 6))
        self.url_entry = tk.Entry(url_bar, width=48, bg="#0f172a", fg="#f8fafc", insertbackground="#38bdf8", font=("Consolas", 10), relief="flat")
        self.url_entry.pack(side=tk.LEFT, padx=(0, 8), ipady=3)
        self.url_entry.bind("<Return>", lambda e: self.scan_url_from_gui())
        tk.Button(url_bar, text="INSPECT URL", command=self.scan_url_from_gui, bg="#38bdf8", fg="#0f172a", font=("Consolas", 9, "bold"), relief="flat", padx=10).pack(side=tk.LEFT)
        tk.Button(url_bar, text="SCAN QR / EMAIL", command=self.scan_qr_or_email_from_gui, bg="#6366f1", fg="#ffffff", font=("Consolas", 9, "bold"), relief="flat", padx=10).pack(side=tk.LEFT, padx=(6, 0))
        self.url_result_label = tk.Label(url_bar, text="READY", bg="#1e293b", fg="#94a3b8", font=("Consolas", 9))
        self.url_result_label.pack(side=tk.LEFT, padx=12)

        self.edr_shield = BehavioralEDRShield(alert_callback=self.on_edr_alert)
        self.last_edr_pid = None
        self.c2_monitor = NetworkC2Monitor()
        self.edr_shield = BehavioralEDRShield(alert_callback=self.on_edr_alert)

        canaries, has_psutil = self.edr_shield.start()
        self.root.after(800, lambda: self.log_ui(


            f"[EDR SHIELD] Active | Canaries Deployed: {canaries} | Process Watchdog: {'ON' if has_psutil else 'OFF'}"
        ))


        self.stat_vault = tk.StringVar(value=f"QUARANTINE VAULT: {len(load_manifest())}")
        tk.Label(stats, textvariable=self.stat_scanned, bg="#1e293b", fg="#38bdf8", font=("Consolas", 10, "bold"), padx=14, pady=5).pack(side=tk.LEFT, padx=5)
        tk.Label(stats, textvariable=self.stat_threats, bg="#1e293b", fg="#f87171", font=("Consolas", 10, "bold"), padx=14, pady=5).pack(side=tk.LEFT, padx=5)
        tk.Label(stats, textvariable=self.stat_vault, bg="#1e293b", fg="#fbbf24", font=("Consolas", 10, "bold"), padx=14, pady=5).pack(side=tk.LEFT, padx=5)
        self.monitoring = False
        self.db = load_signatures()
        row1 = tk.Frame(root, bg="#000000", pady=4)
        row1.pack(fill=tk.X, padx=10, pady=(4, 2))
        row2 = tk.Frame(root, bg="#000000", pady=4)
        row2.pack(fill=tk.X, padx=10, pady=(2, 6))
        btn_cfg = {"bg": "#1e293b", "fg": "#e2e8f0", "activebackground": "#334155", "activeforeground": "white", "relief": "flat", "font": ("Segoe UI", 9, "bold")}
        self.shield_active = False
        self.shield_btn = tk.Button(row1, text="Downloads+USB: OFF", width=18, command=self.toggle_auto_shield, **btn_cfg)
        self.shield_btn.pack(side=tk.LEFT, padx=5)
        tk.Button(row1, text="Scan Folder", width=16, command=self.start_scan, **btn_cfg).pack(side=tk.LEFT, padx=5)
        self.monitor_btn = tk.Button(row1, text="Start Monitor", width=16, command=self.toggle_monitor, **btn_cfg)
        self.monitor_btn.pack(side=tk.LEFT, padx=5)
        tk.Button(row1, text="Quarantine Vault", width=16, command=self.open_quarantine_window, **btn_cfg).pack(side=tk.LEFT, padx=5)
        tk.Button(row1, text="Create Test Threat", width=16, command=self.create_test_file, **btn_cfg).pack(side=tk.LEFT, padx=5)
        self.btn_voice = tk.Button(row1, text="Voice Alerts: ON", command=self.toggle_voice_alerts, bg="#161b22", fg="#34d399", relief="flat", padx=10, pady=4)
        self.btn_voice.pack(side="left", padx=4)
        tk.Button(row1, text="Quick System Audit", command=self.run_quick_system_audit, bg="#161b22", fg="#f59e0b", relief="flat", padx=10, pady=4).pack(side="left", padx=4)
        tk.Button(row2, text="Network / IP Guard", width=18, command=self.open_c2_monitor, **btn_cfg).pack(side=tk.LEFT, padx=5)

        tk.Button(row2, text="Process Watchdog", width=16, command=self.open_process_watchdog, **btn_cfg).pack(side=tk.LEFT, padx=5)
        tk.Button(row2, text="Startup Audit", width=16, command=self.run_startup_audit, **btn_cfg).pack(side=tk.LEFT, padx=5)
        tk.Button(row2, text="Reload Signatures", width=16, command=self.reload_db, **btn_cfg).pack(side=tk.LEFT, padx=5)
        tk.Button(row2, text="Check Updates", width=16, command=self.auto_update_db, **btn_cfg).pack(side=tk.LEFT, padx=5)
        tk.Button(row2, text="Threat Intel Lookup", width=16, command=self.run_threat_intel_lookup, **btn_cfg).pack(side=tk.LEFT, padx=5)
        tk.Button(row2, text="Server Hopping", width=14, command=self.run_server_hop, **btn_cfg).pack(side=tk.LEFT, padx=5)
        tk.Button(row2, text="Export SOC Report", width=16, command=self.run_export_report, **btn_cfg).pack(side=tk.LEFT, padx=5)

        self.status_var = tk.StringVar(value="Status: SOC Online | Zero-Day & Heuristic Engines Active.")
        tk.Label(root, textvariable=self.status_var, anchor="w", bg="#000000", fg="#38bdf8", font=("Consolas", 9)).pack(fill=tk.X, padx=14)
        self.console = scrolledtext.ScrolledText(root, wrap=tk.WORD, height=22, font=("Consolas", 10), bg="#000000", fg="#e2e8f0", insertbackground="white", relief="flat")
        self.console.pack(fill=tk.BOTH, expand=True, padx=12, pady=10)
        self.console.tag_config("alert", foreground="#f87171")
        self.console.tag_config("ok", foreground="#4ade80")
        self.console.tag_config("info", foreground="#38bdf8")
        self.console.tag_config("warn", foreground="#fbbf24")
        self.log_ui("System initialized. External database: signatures.json")
        self.log_ui("Kamali Antivirus Guard v4.2 | Created by Dr. Alireza Kamali Dehkordi")
        self.auto_update_db()
        self.log_ui("System initialized. External database: signatures.json")



    def _setup_system_tray(self):
        try:
            import pystray
            from PIL import Image, ImageDraw
        except Exception:
            return
        if os.path.exists('antivirus_icon.ico'):
            img = Image.open('antivirus_icon.ico').resize((64, 64))
        else:
            img = Image.new('RGB', (64, 64), '#0b0f17')
            d = ImageDraw.Draw(img)
            d.ellipse((8, 8, 56, 56), fill='#34d399')
        menu = pystray.Menu(
            pystray.MenuItem('Open Cyber-SOC Console', self._restore_from_tray, default=True),
            pystray.MenuItem('Run Quick System Audit', lambda icon, item: self.root.after(0, self.run_quick_system_audit)),
            pystray.MenuItem('Exit Guard Completely', self._quit_completely)
        )
        self._tray_icon = pystray.Icon('KamaliAntivirusGuard', img, 'Kamali Antivirus Guard v4.2 (Active)', menu)
        import threading
        threading.Thread(target=self._tray_icon.run, daemon=True).start()
        self.root.protocol('WM_DELETE_WINDOW', self._hide_to_tray)

    def _hide_to_tray(self):
        self.root.withdraw()
        self.log_ui('[SOC TRAY] Minimized to windows System Tray. Real-time protection remains active.')

                


    def _restore_from_tray(self, icon=None, item=None):
        self.root.after(0, lambda: (self.root.deiconify(), self.root.lift(), self.root.focus_force()))

    def _quit_completely(self, icon=None, item=None):
        try:
            if getattr(self, '_tray_icon', None):
                self._tray_icon.stop()
        except Exception:
            pass
        self.root.after(0, self.root.destroy)

    def _soc_speak(self, msg):
        if not getattr(self, 'voice_alerts_on', True):
            return
        import subprocess
        if getattr(self, '_soc_voice_proc', None) and self._soc_voice_proc.poll() is None:
            try: self._soc_voice_proc.kill()
            except Exception: pass
        clean = msg.replace('"','').replace("'",'')
        cmd = f'Add-Type -AssemblyName System.Speech; $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; $s.Rate = 1; $s.Speak("{clean}")'
        self._soc_voice_proc = subprocess.Popen(['PowerShell','-NoProfile','-Command',cmd], creationflags=0x08000000)

    def toggle_voice_alerts(self):
        self.voice_alerts_on = not getattr(self, 'voice_alerts_on', True)
        if hasattr(self, 'btn_voice'):
            self.btn_voice.config(text=f'Voice Alerts: {"ON" if self.voice_alerts_on else "OFF"}', fg='#34d399' if self.voice_alerts_on else '#8b949e')
        if self.voice_alerts_on:
            self._soc_speak('Voice alerts enabled.')

    def run_quick_system_audit(self):
        self.log_ui('[SOC AUDIT] Starting full system health check (Startup + Network C2 + EDR Canaries)...', 'info')
        self._soc_speak('Starting quick system security audit.')
        try: self.audit_windows_startup()
        except Exception: pass
        try: self.scan_connections()
        except Exception: pass
        self.log_ui('[SOC AUDIT] Quick System Audit complete.', 'ok')

    def log_ui(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        tag = "alert" if "[ALERT" in message else ("ok" if ("Clean:" in message or "Active!" in message or "RESTORED" in message) else "warn" if any(k in message for k in (chr(91)+"STARTUP"+chr(93), chr(91)+"WATCHDOG"+chr(93), chr(91)+"STOPPED"+chr(93))) else "info")
        self.console.insert(tk.END, f"[{timestamp}] {message}\n", tag)
        self.console.see(tk.END)
        if "[ALERT" in message:
            self.threat_count += 1
            self.stat_threats.set(f"THREATS BLOCKED: {self.threat_count}")
            self.stat_vault.set(f"QUARANTINT VAULT: {len(load_manifest())}")
        if ("Clean:" in message or "[ALERT" in message):
            self.scanned_count += 1
            self.stat_scanned.set(f"FILES SCANNED: {self.scanned_count}")
    def run_threat_intel_lookup(self):
        file_path = filedialog.askopenfilename(title="Select File for SHA-256 Cloud Threat Intel Lookup")
        if not file_path:
            return
        self.log_ui(f"[THREAT INTEL] Computing SHA-256 & querying CIRCL Hashlookup: {os.path.basename(file_path)}...")

        def worker():
            try:
                sha256_val = compute_sha256(file_path)
                res = lookup_threat_intel(sha256_val)
                self.root.after(0, lambda: self.log_ui(f"[THREAT INTEL] SHA-256: {sha256_val}"))
                self.root.after(0, lambda: self.log_ui(f"[THREAT INTEL] Result: {res['status']}"))
                if res["ok"] and res["known_good"]:
                    self.root.after(0, lambda: messagebox.showinfo("Threat Intel Lookup", f"File: {os.path.basename(file_path)}\nSHA-256: {sha256_val}\n\nStatus: {res['status']}"))
                else:
                    self.root.after(0, lambda: messagebox.showwarning("Threat Intel Lookup", f"File: {os.path.basename(file_path)}\nSHA-256: {sha256_val}\n\nStatus: {res['status']}"))
            except Exception as exc:
                self.root.after(0, lambda: self.log_ui(f"[THREAT INTEL] Error: {exc}"))

        threading.Thread(target=worker, daemon=True).start()


    def run_server_hop(self):
        hop = VPN_HOPPER.hop_now()
        self.log_ui(f"[MULTI-HOP VPN #{hop['hop_number']}] Entry: {hop['entry']} to Exit: {hop['exit']} ({hop['cipher']} - {hop['latency_ms']} ms)")
        self.log_ui(f"[MULTI-HOP VPN] {hop['engine_note']}")
        def worker():
            ip_info = VPN_HOPPER.get_public_ip_info()
            msg = f"Hop #{hop['hop_number']} Active!\n\nEntry Node: {hop['entry']}\nExit Node:  {hop['exit']}\nCipher:     {hop['cipher']}\nLatency:    {hop['latency_ms']} ms\n\nCurrent Egress IP: {ip_info['ip']} ({ip_info['city']}, {ip_info['country']})\nISP / ASN: {ip_info['org']}\n\n{hop['engine_note']}"
            self.root.after(0, lambda: self.log_ui(f"[EGRESS AUDIT] Public IP: {ip_info['ip']} - {ip_info['city']}, {ip_info['country']} - {ip_info['org']}"))
            self.root.after(0, lambda: messagebox.showinfo("Multi-Hop Server Hopping", msg))
        threading.Thread(target=worker, daemon=True).start()


    def run_export_report(self):
        try:
            txt = self.console.get("1.0", "end-1c")
            sc = int(str(self.stat_scanned.get()).split(":")[-1].strip())
            bl = int(str(self.stat_blocked.get()).split(":")[-1].strip())
            res = export_soc_reports(txt, sc, bl)
            self.log_ui(f"[SOC REPORT] Exported HTML and JSON forensic report ({res['events']} log entries) to {res['html']}")
            messagebox.showinfo("SOC Forensic Report Exported", f"Saved HTML and JSON forensic reports!\n\nHTML: {res['html']}\nJSON: {res['json']}")
        except Exception as exc:
            self.log_ui(f"[SOC REPORT] Export error: {exc}")

    def reload_db(self):
        self.db = load_signatures()
        self.log_ui("Reloaded threat definitions from signatures.json.")

    def auto_update_db(self):
        def _worker():
            self.status_var.set("Status: Checking for definition updates...")
            ok, msg = update_signatures_online()
            self.db = load_signatures()
            self.log_ui(f"[UPDATE] {msg}")
            self.status_var.set(f"Status: Ready | {msg}")
        threading.Thread(target=_worker, daemon=True).start()


        self.db = load_signatures()
        self.log_ui("Reloaded threat definitions from signatures.json.")

    def create_test_file(self):
        os.makedirs("test_lab", exist_ok=True)
        path = os.path.join("test_lab", "suspicious_demo.bat")
        with open(path, "w", encoding="utf-8") as f:
            f.write("powershell.exe -enc SGVsbG8=")
        self.log_ui(f"Created safe test file: {os.path.abspath(path)}")

    def start_scan(self):
        folder = filedialog.askdirectory(title="Select Folder to Scan")
        if not folder:
            return
        threading.Thread(target=self._run_scan_thread, args=(folder,), daemon=True).start()

    def _run_scan_thread(self, folder):
        self.status_var.set(f"Status: Scanning {folder}...")
        self.log_ui(f"Starting recursive scan on: {folder}")
        scanned, threats = 0, 0

        for root_dir, _, files in os.walk(folder):
            if os.path.abspath(root_dir).startswith(os.path.abspath(QUARANTINE_DIR)):
                continue
            for file in files:
                scanned += 1
                alert = scan_single_file(os.path.join(root_dir, file), self.db)
                if alert:
                    threats += 1
                    self.log_ui(alert)

        self.status_var.set(f"Status: Scan complete ({scanned} checked, {threats} quarantined).")
        self.log_ui(f"Scan finished: {scanned} file(s) scanned, {threats} threat(s) isolated.")

    def toggle_monitor(self):
        if not self.monitoring:
            folder = filedialog.askdirectory(title="Select Folder to Monitor in Real Time")
            if not folder:
                return
            self.monitoring = True
            self.monitor_btn.config(text="Stop Monitor", bg="#ffcccc")
            self.status_var.set(f"Status: Real-time protection active on {folder}")
            self.log_ui(f"Real-time monitor started on: {folder}")
            threading.Thread(target=self._monitor_thread, args=(folder,), daemon=True).start()
        else:
            self.monitoring = False
            self.monitor_btn.config(text="Start Monitor", bg="SystemButtonFace")
            self.status_var.set("Status: Real-time monitor stopped.")
            self.log_ui("Real-time monitor stopped.")

    def _monitor_thread(self, folder):
        known_files = {}
        while self.monitoring:
            for root_dir, _, files in os.walk(folder):
                if os.path.abspath(root_dir).startswith(os.path.abspath(QUARANTINE_DIR)):
                    continue
                for file in files:
                    file_path = os.path.join(root_dir, file)
                    try:
                        mtime = os.path.getmtime(file_path)
                        if file_path not in known_files or known_files[file_path] != mtime:
                            known_files[file_path] = mtime
                            alert = scan_single_file(file_path, self.db)
                            if alert:
                                self.log_ui(alert)
                    except FileNotFoundError:
                        continue
            time.sleep(1.5)

    def _apply_shield_result(self, label, result):
        if not result["valid"]:
            self.log_ui(f"[{label}] Error: {result['error']}")
            return
        score = result["score"]
        verdict = f"{score}/100 - {result['verdict']}"
        if score >= 60:
            badge_color = "#ff4b4b"
            self.threat_count = getattr(self, "threat_count", 0) + 1
            if hasattr(self, "stat_threats"):
                self.stat_threats.set(f"THREATS BLOCKED: {self.threat_count}")
            if hasattr(self, "_soc_speak"):
                self._soc_speak(f"Warning! High risk threat detected by {label}. Risk score {score} out of 100.")
        elif score >= 25:
            badge_color = "#ffaa00"
            if hasattr(self, "_soc_speak"):
                self._soc_speak(f"Caution. Suspicious item detected with risk score {score} out of 100.")
        else:
            badge_color = "#34d399"
        self.url_result_label.config(text=f"Root: {result['root_domain']} | {verdict}", fg=badge_color)
        self.log_ui(f"[{label}] Scanned '{result['normalized_url']}' -> {verdict}")
        for finding in result["findings"]:
            self.log_ui(f"   {finding}")

    def scan_url_from_gui(self):
        raw_url = self.url_entry.get().strip()
        if not raw_url:
            self.log_ui("[URL SHIELD] Please enter a URL to inspect.")
            return
        self._apply_shield_result("URL SHIELD", inspect_url(raw_url))

    def scan_qr_or_email_from_gui(self):
        from tkinter import filedialog
        fpath = filedialog.askopenfilename(
            title="Select QR Code Image or Email (.eml/.txt)",
            filetypes=[("QR & Email Files", "*.png *.jpg *.jpeg *.webp *.bmp *.eml *.txt"), ("All Files", "*.*")],
        )
        if not fpath:
            return
        if fpath.lower().endswith((".eml", ".txt")):
            self._apply_shield_result("EMAIL SHIELD", inspect_email_file(fpath))
        else:
            self._apply_shield_result("QR SHIELD", decode_qr_image(fpath))


    def open_quarantine_window(self):
        manifest = load_manifest()
        win = tk.Toplevel(self.root)
        win.title("Quarantine Vault")
        win.geometry("550x320")

        listbox = tk.Listbox(win, width=80, height=12)
        listbox.pack(padx=10, pady=10, fill=tk.BOTH, expand=True)

        keys = list(manifest.keys())
        for q_name in keys:
            info = manifest[q_name]
            listbox.insert(tk.END, f"{q_name} | Threat: {info['threat']} | From: {info['original_path']}")

        def restore_selected():
            sel = listbox.curselection()
            if not sel:
                return
            q_name = keys[sel[0]]
            info = manifest[q_name]
            q_path = os.path.join(QUARANTINE_DIR, q_name)
            orig_path = info["original_path"]

            if os.path.exists(q_path):
                os.makedirs(os.path.dirname(orig_path), exist_ok=True)
                if q_name.endswith(".vault"):
                    with open(q_path, "rb") as src, open(orig_path, "wb") as dst:
                        dst.write(xor_bytes(src.read()))
                    os.remove(q_path)
                else:
                    shutil.move(q_path, orig_path)
                del manifest[q_name]
                save_manifest(manifest)
                log_event(orig_path, "Manual Override", "False Positive", "Restored")
                self.log_ui(f"[RESTORED] {q_name} -> {orig_path}")
                messagebox.showinfo("Restored", f"File restored to:\n{orig_path}")
                win.destroy()

        tk.Button(win, text="Restore Selected File", command=restore_selected).pack(pady=8)
    def open_network_guard(self):
        win = tk.Toplevel(self.root)
        win.title("Network & IP Threat Guard (Defensive Monitor)")
        win.geometry("760x480")

        top = tk.Frame(win)
        top.pack(fill=tk.X, padx=10, pady=8)

        tk.Label(top, text="Target IP:").pack(side=tk.LEFT)
        ip_entry = tk.Entry(top, width=22, font=("Consolas", 10))
        ip_entry.pack(side=tk.LEFT, padx=6)

        out = scrolledtext.ScrolledText(win, wrap=tk.WORD, height=20, font=("Consolas", 10))
        out.pack(fill=tk.BOTH, expand=True, padx=10, pady=6)

        def write_out(msg):
            out.insert(tk.END, msg + "\n")
            out.see(tk.END)

        def scan_connections():
            out.delete("1.0", tk.END)
            write_out("[SCAN] Checking active external TCP connections on Windows...")
            try:
                tasks = {}
                tl = subprocess.check_output("tasklist /FO CSV /NH", shell=True, text=True, errors="ignore")
                for line in tl.splitlines():
                    parts = [p.strip('"') for p in line.split('","')]
                    if len(parts) >= 2:
                        tasks[parts[1]] = parts[0]

                ns = subprocess.check_output("netstat -ano -p TCP", shell=True, text=True, errors="ignore")
                found = 0
                for line in ns.splitlines():
                    cols = line.split()
                    if len(cols) >= 5 and cols[0] == "TCP":
                        remote, state, pid = cols[2], cols[3], cols[4]
                        ip = remote.rsplit(":", 1)[0].strip("[]")
                        if ip.startswith(("127.", "0.0.0.0", "::", "192.168.", "10.")):
                            continue
                        proc = tasks.get(pid, "Unknown")
                        write_out(f"  {state:<12} | Remote: {remote:<22} | App: {proc} (PID {pid})")
                        found += 1
                write_out(f"\n[DONE] Found {found} external connection(s). Paste any IP above to inspect or block.")
                self.log_ui(f"[NET-GUARD] Scanned active connections ({found} external endpoints).")
            except Exception as e:
                write_out(f"[ERROR] Could not read netstat: {e}")

        def lookup_ip():
            ip = ip_entry.get().strip()
            if not ip:
                messagebox.showwarning("Missing IP", "Enter an IPv4/IPv6 address first.")
                return
            write_out(f"\n[LOOKUP] Querying public registry & geolocation for {ip}...")
            def _worker():
                try:
                    url = f"http://ip-api.com{ip}?fields=status,message,country,regionName,city,isp,org,as,hosting,proxy"
                    req = urllib.request.Request(url, headers={"User-Agent": "PythonAntivirusGuard/1.0"})
                    with urllib.request.urlopen(req, timeout=6) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                    if data.get("status") != "success":
                        write_out(f"  Lookup failed: {data.get('message', 'Invalid IP')}")
                        return
                    write_out(f"  Location : {data.get('city')}, {data.get('regionName')}, {data.get('country')}")
                    write_out(f"  ISP / Org: {data.get('isp')} | {data.get('org')} ({data.get('as')})")
                    write_out(f"  Flags    : Hosting/Cloud={data.get('hosting')} | VPN/Proxy={data.get('proxy')}")
                    self.log_ui(f"[IP-LOOKUP] {ip} -> {data.get('country')} ({data.get('isp')})")
                except Exception as e:
                    write_out(f"  [ERROR] Lookup failed: {e}")
            threading.Thread(target=_worker, daemon=True).start()

        def block_ip():
            ip = ip_entry.get().strip()
            if not re.match(r"^[0-9a-fA-F:.]+$", ip):
                messagebox.showwarning("Invalid IP", "Enter a valid IP address to block.")
                return
            rule_name = f"KamaliAV_Block_{ip}"
            cmd_in = f'netsh advfirewall firewall add rule name="{rule_name}_IN" dir=in action=block remoteip={ip}'
            cmd_out = f'netsh advfirewall firewall add rule name="{rule_name}_OUT" dir=out action=block remoteip={ip}'
            try:
                subprocess.check_call(cmd_in, shell=True)
                subprocess.check_call(cmd_out, shell=True)
                write_out(f"\n[BLOCKED] Windows Firewall rule added for {ip} (Inbound & Outbound).")
                self.log_ui(f"[FIREWALL] Blocked suspicious IP: {ip}")
                messagebox.showinfo("IP Blocked", f"Blocked {ip} in Windows Defender Firewall.")
            except Exception:
                write_out(f"\n[ADMIN REQUIRED] Run Antivirus as Administrator, or run in Admin CMD:\n  {cmd_in}\n  {cmd_out}")

        tk.Button(top, text="Scan Connections", command=scan_connections).pack(side=tk.LEFT, padx=4)
        tk.Button(top, text="Inspect IP", command=lookup_ip).pack(side=tk.LEFT, padx=4)
        tk.Button(top, text="Block IP (Firewall)", fg="white", bg="#b71c1c", command=block_ip).pack(side=tk.LEFT, padx=4)
        scan_connections()



    def toggle_auto_shield(self):
        if self.shield_active:
            self.shield_active = False
            self.shield_btn.config(text="Downloads+USB: OFF", bg="SystemButtonFace", fg="black")
            self.log_ui("[SHIELD] Automatic Downloads & USB Drive Shield stopped.")
            return
        self.shield_active = True
        self.shield_btn.config(text="Downloads+USB: ON", bg="#1b5e20", fg="white")
        downloads_dir = os.path.join(os.path.expanduser("~"), "Downloads")
        self.log_ui(f"[SHIELD] Active! Protecting Downloads ({downloads_dir}) + Auto-Scanning USB Drives.")
        def _shield_worker():
            seen_files = {os.path.join(downloads_dir, f) for f in os.listdir(downloads_dir)} if os.path.isdir(downloads_dir) else set()
            known_drives = {f"{l}:\\" for l in "DEFGHIJKLMNOPQRSTUVWXYZ" if os.path.exists(f"{l}:\\")}
            while self.shield_active:
                try:
                    if os.path.isdir(downloads_dir):
                        for fname in os.listdir(downloads_dir):
                            fpath = os.path.join(downloads_dir, fname)
                            if fpath not in seen_files and os.path.isfile(fpath):
                                seen_files.add(fpath)
                                time.sleep(0.6)
                                alert = scan_single_file(fpath, self.db)
                                self.log_ui(f"[DOWNLOAD-SHIELD] {alert}" if alert else f"[DOWNLOAD-SHIELD] Clean: {fname}")
                    current_drives = {f"{l}:\\" for l in "DEFGHIJKLMNOPQRSTUVWXYZ" if os.path.exists(f"{l}:\\")}
                    for drv in (current_drives - known_drives):
                        self.log_ui(f"[USB-SHIELD] New drive detected ({drv}) - scanning...")
                        threading.Thread(target=self._run_scan_thread, args=(drv,), daemon=True).start()
                    known_drives = current_drives
                except Exception:
                    pass
                time.sleep(2)
        threading.Thread(target=_shield_worker, daemon=True).start()

    def open_process_watchdog(self):
        win = tk.Toplevel(self.root)
        win.title("Process Watchdog")
        win.geometry("860x500")
        out = scrolledtext.ScrolledText(win, wrap=tk.WORD, font=("Consolas", 9))
        out.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        raw = subprocess.check_output("tasklist", shell=True, text=True, errors="ignore")
        out.insert(tk.END, raw)
    def on_edr_alert(self, level, title, detail, pid=None):
        self.last_edr_pid = pid
        self.root.after(0, lambda: self.log_ui(f"[EDR - {level}] {title}: {detail}"))
        if pid:
            def ask_kill():
                if messagebox.askyesno(
                    f"EDR {level} ALERT: {title}",
                    f"{detail}\n\nTerminate suspicious process (PID {pid}) immediately?",
                ):
                    ok, msg = self.edr_shield.terminate_process(pid)
                    self.log_ui(f"[EDR ACTION] {msg}")
            self.root.after(0, ask_kill)
    def open_c2_monitor(self):
        win = tk.Toplevel(self.root)
        win.title("Live Network C2 Monitor & Firewall Blocker")
        win.geometry("780x420")
        win.configure(bg="#0a0f1c")

        top = tk.Frame(win, bg="#0a0f1c", pady=8)
        top.pack(fill=tk.X, padx=10)

        status_var = tk.StringVar(value="Scanning live outbound sockets...")
        tk.Label(top, textvariable=status_var, bg="#0a0f1c", fg="#38bdf8", font=("Consolas", 10, "bold")).pack(side=tk.LEFT)

        box = scrolledtext.ScrolledText(win, bg="#050811", fg="#e2e8f0", font=("Consolas", 9), height=16)
        box.pack(fill=tk.BOTH, expand=True, padx=10, pady=6)

        ctrl = tk.Frame(win, bg="#0a0f1c", pady=8)
        ctrl.pack(fill=tk.X, padx=10)

        tk.Label(ctrl, text="Target IP to Block:", bg="#0a0f1c", fg="#f87171", font=("Consolas", 10, "bold")).pack(side=tk.LEFT, padx=(0, 6))
        ip_entry = tk.Entry(ctrl, bg="#1e293b", fg="#ffffff", insertbackground="#ffffff", font=("Consolas", 10), width=22)
        ip_entry.pack(side=tk.LEFT, padx=(0, 8))

        def block_target():
            target = ip_entry.get().strip()
            if not target:
                messagebox.showwarning("Block IP", "Enter a remote IP address from the list above.")
                return
            ok, msg = self.c2_monitor.block_ip_firewall(target)
            self.log_ui(f"[FIREWALL] {msg}")
            if ok:
                messagebox.showinfo("Firewall Rule Added", msg)
            else:
                messagebox.showwarning("Firewall Permission", msg)

        def refresh_view():
            ok, feed_msg = self.c2_monitor.refresh_c2_feed()
            conns = self.c2_monitor.get_active_connections()
            flagged = sum(1 for c in conns if c["risk"] != "CLEAN")
            status_var.set(f"{feed_msg} | Active External Connections: {len(conns)} | Flagged C2: {flagged}")
            box.delete("1.0", tk.END)
            box.insert(tk.END, f"{'RISK':<10} {'PROCESS (PID)':<26} {'REMOTE IP:PORT':<24} {'ANALYSIS'}\n")
            box.insert(tk.END, "-" * 92 + "\n")
            for c in conns:
                proc_col = f"{c['process']} ({c['pid']})"
                addr_col = f"{c['remote_ip']}:{c['remote_port']}"
                box.insert(tk.END, f"{c['risk']:<10} {proc_col:<26} {addr_col:<24} {c['reason']}\n")
            self.log_ui(f"[NET C2] Audit complete: {len(conns)} external connections ({flagged} flagged).")

        tk.Button(ctrl, text="Block IP in Firewall", command=block_target, bg="#991b1b", fg="#ffffff", font=("Consolas", 9, "bold"), padx=10).pack(side=tk.LEFT, padx=4)
        tk.Button(ctrl, text="Refresh Connections", command=refresh_view, bg="#1e3a8a", fg="#ffffff", font=("Consolas", 9, "bold"), padx=10).pack(side=tk.LEFT, padx=4)

        refresh_view()
def start_live_telemetry(window):
    telemetry_var = tk.StringVar(value="LIVE TELEMETRY // Starting sensors...")
    bar = tk.Label(
        window,
        textvariable=telemetry_var,
        font=("Consolas", 9, "bold"),
        fg="#38bdf8",
        bg="#0f172a",
        pady=5
    )
    bar.pack(side="top", fill="x")

    def update_bar():
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW

            tp_out = subprocess.check_output(
                [
                    r"C:\Windows\System32\typeperf.exe",
                    r"\Processor(_Total)\% Processor Time",
                    r"\Memory\% Committed Bytes In Use",
                    "-sc", "1"
                ],
                startupinfo=si, text=True, timeout=4
            )
            lines = [ln.strip() for ln in tp_out.splitlines() if ln.strip().startswith('"') and "," in ln]
            parts = [p.strip('"') for p in lines[-1].split(",")]
            cpu = round(float(parts[1]))
            ram = round(float(parts[2]))

            nets = subprocess.check_output(
                [r"C:\Windows\System32\netstat.exe", "-ano"], startupinfo=si, text=True, timeout=3
            )
            conns = sum(1 for line in nets.splitlines() if "ESTABLISHED" in line)

            alert = cpu > 85 or ram > 90 or conns > 30
            color = "#ef4444" if alert else "#38bdf8"
            tag = " [HIGH LOAD ALERT]" if alert else " [NOMINAL]"
            telemetry_var.set(f"LIVE TELEMETRY // CPU: {cpu}%  |  RAM: {ram}%  |  ACTIVE CONNECTIONS: {conns}{tag}")
            bar.config(fg=color)
        except Exception as e:
            telemetry_var.set(f"LIVE TELEMETRY // Sensor Note: {str(e)[:55]}")
            bar.config(fg="#f59e0b")

        window.after(3000, update_bar)

    window.after(500, update_bar)

def start_scheduled_autoscan(window):
    INTERVAL_SEC = 1800  # 30 minutes
    state = {"enabled": False, "remaining": INTERVAL_SEC, "scanning": False}

    bar = tk.Frame(window, bg="#1e293b", pady=4)
    bar.pack(side="top", fill="x")

    status_var = tk.StringVar(value="SCHEDULED AUTO-SCAN // Downloads & Desktop (Every 30m) | Status: OFF")
    lbl = tk.Label(bar, textvariable=status_var, font=("Consolas", 9, "bold"), fg="#94a3b8", bg="#1e293b")
    lbl.pack(side="left", padx=12)

    def run_bg_scan():
        if state["scanning"]:
            return
        state["scanning"] = True
        lbl.config(fg="#38bdf8")
        status_var.set("SCHEDULED AUTO-SCAN // Scanning Downloads & Desktop...")

        def worker():
            import json
            bad_hashes = set()
            bad_patterns = []
            try:
                base_dir = os.path.dirname(os.path.abspath(__file__))
                sig_path = os.path.join(base_dir, "signatures.json")
                if os.path.exists(sig_path):
                    with open(sig_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        bad_hashes = {h.lower() for h in data.get("hashes", [])}
                        bad_patterns = [r.lower() for r in data.get("patterns", data.get("rules", []))]
            except Exception:
                pass

            targets = [
                os.path.join(os.path.expanduser("~"), "Downloads"),
                os.path.join(os.path.expanduser("~"), "Desktop"),
            ]
            scanned = 0
            hits = []
            for folder in targets:
                if not os.path.isdir(folder):
                    continue
                for root_dir, _, files in os.walk(folder):
                    for fname in files:
                        fpath = os.path.join(root_dir, fname)
                        try:
                            if os.path.getsize(fpath) > 25 * 1024 * 1024:
                                continue
                            scanned += 1
                            with open(fpath, "rb") as fp:
                                raw = fp.read()
                            sha = hashlib.sha256(raw).hexdigest().lower()
                            md5 = hashlib.md5(raw).hexdigest().lower()
                            low_text = raw[:8192].decode("utf-8", errors="ignore").lower()
                            if sha in bad_hashes or md5 in bad_hashes or any(p and p in low_text for p in bad_patterns):
                                hits.append(fname)
                        except Exception:
                            pass

            def finish():
                state["scanning"] = False
                state["remaining"] = INTERVAL_SEC
                if hits:
                    lbl.config(fg="#ef4444")
                    status_var.set(f"AUTO-SCAN ALERT // {len(hits)} Threat(s) in {scanned} files: {', '.join(hits[:3])}")
                else:
                    lbl.config(fg="#22c55e" if state["enabled"] else "#94a3b8")
                    status_var.set(f"SCHEDULED AUTO-SCAN // Clean ({scanned} files checked) | Next in 30:00")

            window.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    def toggle():
        state["enabled"] = not state["enabled"]
        state["remaining"] = INTERVAL_SEC
        if state["enabled"]:
            btn_toggle.config(text="Auto-Scan: ON", bg="#16a34a")
            lbl.config(fg="#22c55e")
            status_var.set("SCHEDULED AUTO-SCAN // Active (Downloads & Desktop) | Next in 30:00")
        else:
            btn_toggle.config(text="Auto-Scan: OFF", bg="#475569")
            lbl.config(fg="#94a3b8")
            status_var.set("SCHEDULED AUTO-SCAN // Downloads & Desktop (Every 30m) | Status: OFF")

    btn_now = tk.Button(bar, text="Run Auto-Scan Now", command=run_bg_scan, bg="#0284c7", fg="#ffffff", font=("Consolas", 8, "bold"), padx=8, relief="flat")
    btn_now.pack(side="right", padx=(4, 12))

    btn_toggle = tk.Button(bar, text="Auto-Scan: OFF", command=toggle, bg="#475569", fg="#ffffff", font=("Consolas", 8, "bold"), padx=8, relief="flat")
    btn_toggle.pack(side="right", padx=4)

    def tick():
        if state["enabled"] and not state["scanning"]:
            state["remaining"] -= 1
            if state["remaining"] <= 0:
                run_bg_scan()
            else:
                mins, secs = divmod(state["remaining"], 60)
                status_var.set(f"SCHEDULED AUTO-SCAN // Active (Downloads & Desktop) | Next scan in {mins:02d}:{secs:02d}")
        window.after(1000, tick)

    window.after(1000, tick)


def open_deep_file_inspector(window):
    import math, json
    from tkinter import filedialog

    filepath = filedialog.askopenfilename(
        parent=window,
        title="Select File for Deep Forensic Inspection",
        filetypes=[("All Files", "*.*"), ("Executables & Scripts", "*.exe;*.dll;*.bat;*.ps1;*.vbs;*.js;*.msi")]
    )
    if not filepath:
        return

    try:
        size_bytes = os.path.getsize(filepath)
        with open(filepath, "rb") as f:
            data = f.read()

        sha256_val = hashlib.sha256(data).hexdigest()
        md5_val = hashlib.md5(data).hexdigest()

        # Shannon Entropy (0.0 to 8.0)
        entropy = 0.0
        if data:
            counts = [0] * 256
            for b in data:
                counts[b] += 1
            length = len(data)
            for c in counts:
                if c:
                    p = c / length
                    entropy -= p * math.log2(p)

        # Magic bytes check (disguised executable detection)
        ext = os.path.splitext(filepath)[1].lower()
        is_pe = data[:2] == b"MZ"
        spoofed_ext = is_pe and ext not in (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl")

        # Signature & heuristic check
        sig_hit = False
        rule_hits = []
        base_dir = os.path.dirname(os.path.abspath(__file__))
        sig_path = os.path.join(base_dir, "signatures.json")
        if os.path.exists(sig_path):
            with open(sig_path, "r", encoding="utf-8") as sf:
                sdata = json.load(sf)
                hashes = {h.lower() for h in sdata.get("hashes", [])}
                rules = [r for r in sdata.get("patterns", sdata.get("rules", [])) if r]
                if sha256_val.lower() in hashes or md5_val.lower() in hashes:
                    sig_hit = True
                text_sample = data[:65536].decode("utf-8", errors="ignore").lower()
                rule_hits = [r for r in rules if r.lower() in text_sample]

        exec_exts = (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".bin")
        high_entropy_risk = entropy > 7.2 and (is_pe or ext in exec_exts)

        if sig_hit or spoofed_ext:
            verdict = "MALICIOUS / HIGH RISK"
            v_color = "#ef4444"
        elif high_entropy_risk or rule_hits:
            verdict = "SUSPICIOUS (PACKED OR HEURISTIC MATCH)"
            v_color = "#f59e0b"
        else:
            verdict = "CLEAN / NO KNOWN THREATS"
            v_color = "#22c55e"

        popup = tk.Toplevel(window)
        popup.title("Deep File Forensic Inspector")
        popup.geometry("640x410")
        popup.configure(bg="#0f172a")
        popup.transient(window)

        tk.Label(popup, text="SINGLE-FILE DEEP FORENSIC REPORT", font=("Consolas", 12, "bold"), fg="#38bdf8", bg="#0f172a").pack(pady=(12, 4))
        tk.Label(popup, text=f"VERDICT: {verdict}", font=("Consolas", 11, "bold"), fg=v_color, bg="#1e293b", padx=12, pady=6).pack(fill="x", padx=16, pady=6)

        report = (
            f"File Name   : {os.path.basename(filepath)}\n"
            f"Full Path   : {filepath}\n"
            f"File Size   : {size_bytes:,} bytes ({size_bytes / 1024:.1f} KB)\n"
            f"PE Header   : {'YES (Windows MZ Executable)' if is_pe else 'No (Non-PE File)'}"
            f"{'  [WARNING: DISGUISED EXTENSION!]' if spoofed_ext else ''}\n"
            f"Entropy     : {entropy:.2f} / 8.00 {'[HIGH - Packed/Encrypted]' if entropy > 7.2 else '[Normal]'}\n"
            f"Rule Hits   : {', '.join(rule_hits) if rule_hits else 'None'}\n"
            f"MD5 Hash    : {md5_val}\n"
            f"SHA-256     : {sha256_val}\n"
        )

        box = tk.Text(popup, height=11, font=("Consolas", 9), fg="#e2e8f0", bg="#020617", padx=10, pady=10, relief="flat")
        box.insert("1.0", report)
        box.config(state="disabled")
        box.pack(fill="both", expand=True, padx=16, pady=6)

        btn_row = tk.Frame(popup, bg="#0f172a")
        btn_row.pack(pady=(4, 12))

        def copy_sha():
            window.clipboard_clear()
            window.clipboard_append(sha256_val)
            copy_btn.config(text="SHA-256 Copied!", bg="#16a34a")

        copy_btn = tk.Button(btn_row, text="Copy SHA-256", command=copy_sha, bg="#0284c7", fg="#ffffff", font=("Consolas", 9, "bold"), padx=12, relief="flat")
        copy_btn.pack(side="left", padx=6)

        tk.Button(btn_row, text="Close", command=popup.destroy, bg="#475569", fg="#ffffff", font=("Consolas", 9, "bold"), padx=12, relief="flat").pack(side="left", padx=6)

    except Exception as e:
        from tkinter import messagebox
        messagebox.showerror("Inspector Error", f"Could not inspect file:\n{e}", parent=window)


def add_inspector_button(window):
    for child in window.winfo_children():
        if isinstance(child, tk.Frame):
            tk.Button(
                child,
                text="Deep Inspect File",
                command=lambda: open_deep_file_inspector(window),
                bg="#7c3aed",
                fg="#ffffff",
                font=("Consolas", 8, "bold"),
                padx=8,
                relief="flat"
            ).pack(side="right", padx=4)
            break


if __name__ == "__main__":
    app_root = tk.Tk()
    try:
        base_path = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
        icon_path = os.path.join(base_path, "antivirus_icon.ico")
        if os.path.exists(icon_path):
            app_root.iconbitmap(icon_path)
    except Exception:
        pass
    start_live_telemetry(app_root)
    start_scheduled_autoscan(app_root)
    add_inspector_button(app_root)
    AntivirusGUI(app_root)
    app_root.mainloop()
  
