import csv
from datetime import datetime
import hashlib
import json
import math
import os
import re
import sys
import urllib.request

from yara_scanner import YaraRuleEngine

APP_DIR = os.path.dirname(
    os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)
)
SIGNATURES_FILE = os.path.join(APP_DIR, "signatures.json")
QUARANTINE_DIR = os.path.join(APP_DIR, "quarantine_vault")
MANIFEST_FILE = os.path.join(QUARANTINE_DIR, "manifest.json")
LOG_FILE = os.path.join(APP_DIR, "scan_history.csv")
UPDATE_URL = "https://raw.githubusercontent.com/kamali-2025/kamali-antivirus-guard/refs/heads/main/signatures.json"

# XOR key to neutralize quarantined binaries so they cannot execute on disk
QUARANTINE_XOR_KEY = 0x5A

DOUBLE_EXT_REGEX = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|mp4|txt|zip)\.(exe|scr|bat|cmd|vbs|ps1|js|hta|pif)$",
    re.IGNORECASE,
)
RISKY_EXTS = (".exe", ".dll", ".bat", ".ps1", ".vbs", ".scr", ".cmd", ".hta")
TRUSTED_NAME_HINTS = ("setup", "install", "update", "python")


def xor_bytes(data: bytes, key: int = QUARANTINE_XOR_KEY) -> bytes:
    return bytes(b ^ key for b in data)


def calculate_entropy_from_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    entropy = 0.0
    for count in counts:
        if count:
            p_x = count / length
            entropy -= p_x * math.log2(p_x)
    return round(entropy, 2)


class EnterpriseScannerEngine:
    def __init__(self):
        self.yara_engine = YaraRuleEngine()
        self.db = self.load_signatures()
        self.compiled_rules = self._compile_heuristics()

    def load_signatures(self):
        default_db = {
            "hashes": {
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File"
            },
            "heuristics": {
                "Suspicious PowerShell Execution": r"powershell.*-enc",
                "Dangerous System Eval": r"eval\s*\(\s*base64_decode",
                "Unauthorized Shadow Copy Deletion": r"vssadmin\s+delete\s+shadows",
            },
        }
        if not os.path.exists(SIGNATURES_FILE):
            with open(SIGNATURES_FILE, "w", encoding="utf-8") as f:
                json.dump(default_db, f, indent=4)
            return default_db
        with open(SIGNATURES_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    def _compile_heuristics(self):
        raw_rules = {
            "Suspicious Downloader (certutil/bitsadmin)": r"(certutil\s+-urlcache|bitsadmin\s+transfer|Invoke-WebRequest.*-OutFile)",
            "Registry Persistence Tampering": r"CurrentVersion\\Run",
            "Scheduled Task Persistence": r"schtasks\s+/create",
            "Windows Defender Tampering": r"(Set-MpPreference\s+-DisableRealtimeMonitoring|sc\s+stop\s+WinDefend)",
        }
        raw_rules.update(self.db.get("heuristics", {}))
        compiled = {}
        for name, pattern in raw_rules.items():
            try:
                compiled[name] = re.compile(pattern.encode("utf-8"), re.IGNORECASE)
            except re.error:
                continue
        return compiled

    def update_signatures_online(self):
        try:
            req = urllib.request.Request(
                UPDATE_URL, headers={"User-Agent": "PythonAntivirusGuard/2.0"}
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                remote_db = json.loads(resp.read().decode("utf-8"))

            self.db.setdefault("hashes", {}).update(remote_db.get("hashes", {}))
            self.db.setdefault("heuristics", {}).update(remote_db.get("heuristics", {}))
            self.db["version"] = remote_db.get("version", self.db.get("version", "2.0"))

            with open(SIGNATURES_FILE, "w", encoding="utf-8") as f:
                json.dump(self.db, f, indent=4)
            self.compiled_rules = self._compile_heuristics()
            return True, f"Updated to v{self.db['version']} ({len(self.db['hashes'])} hashes, {len(self.compiled_rules)} rules)"
        except Exception:
            return False, f"Offline mode ({len(self.db.get('hashes', {}))} hashes, {len(self.compiled_rules)} rules active)"

    def log_event(self, file_path, detection_type, threat_name, action):
        file_exists = os.path.isfile(LOG_FILE)
        with open(LOG_FILE, mode="a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(["Timestamp", "File Path", "Detection Type", "Threat Name", "Action"])
            writer.writerow([
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                file_path,
                detection_type,
                threat_name,
                action,
            ])

    def quarantine_file(self, file_path, detection_type, threat_name):
        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        filename = os.path.basename(file_path)
        quarantined_name = f"{filename}.vault"
        quarantined_path = os.path.join(QUARANTINE_DIR, quarantined_name)

        counter = 1
        while os.path.exists(quarantined_path):
            quarantined_name = f"{filename}_{counter}.vault"
            quarantined_path = os.path.join(QUARANTINE_DIR, quarantined_name)
            counter += 1

        original_abs_path = os.path.abspath(file_path)

        # Read original bytes, XOR-neutralize them into vault, then delete original
        with open(file_path, "rb") as src:
            raw_bytes = src.read()
        with open(quarantined_path, "wb") as dst:
            dst.write(xor_bytes(raw_bytes))
        os.remove(file_path)

        manifest = {}
        if os.path.exists(MANIFEST_FILE):
            with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
                manifest = json.load(f)

        manifest[quarantined_name] = {
            "original_path": original_abs_path,
            "detection_type": detection_type,
            "threat": threat_name,
            "quarantined_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=4)

        self.log_event(original_abs_path, detection_type, threat_name, "Quarantined (XOR-Locked)")
        return quarantined_name

    def scan_single_file(self, file_path):
        try:
            fname_lower = os.path.basename(file_path).lower()

            # Layer 1: Double-extension masquerade check (zero disk read needed)
            if DOUBLE_EXT_REGEX.search(fname_lower):
                reason = "Double-Extension Masquerading Attack"
                q_name = self.quarantine_file(file_path, "ZeroDay-Heuristic", reason)
                return f"[ALERT - MASQUERADE] {file_path} ({reason}) -> {q_name}"

            # Layer 2: YARA-X Rule Engine
            yara_res = self.yara_engine.scan_file(file_path)
            if yara_res.get("matched"):
                top = yara_res["matches"][0]
                label = f"YARA:{top['rule']} [{top['mitre']}] (Risk +{yara_res['risk_boost']})"
                q_name = self.quarantine_file(file_path, "YARA-X", label)
                return f"[ALERT - YARA-X] {file_path} ({label}) -> {q_name}"

            # Single-pass file read for Hashing + Regex + Entropy
            sha256_hash = hashlib.sha256()
            md5_hash = hashlib.md5()
            sample_buffer = bytearray()
            max_sample = 1024 * 1024  # 1 MB buffer for regex & entropy

            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    sha256_hash.update(chunk)
                    md5_hash.update(chunk)
                    if len(sample_buffer) < max_sample:
                        needed = max_sample - len(sample_buffer)
                        sample_buffer.extend(chunk[:needed])

            # Layer 3: Cryptographic Hash Signatures (SHA-256 & MD5)
            for digest in (sha256_hash.hexdigest(), md5_hash.hexdigest()):
                if digest in self.db.get("hashes", {}):
                    threat = self.db["hashes"][digest]
                    q_name = self.quarantine_file(file_path, "Signature", threat)
                    return f"[ALERT - SIGNATURE] {file_path} ({threat}) -> {q_name}"

            # Layer 4: Pre-compiled Heuristic Regex Rules
            buffer_bytes = bytes(sample_buffer)
            for rule_name, regex in self.compiled_rules.items():
                if regex.search(buffer_bytes):
                    q_name = self.quarantine_file(file_path, "Heuristic", rule_name)
                    return f"[ALERT - HEURISTIC] {file_path} ({rule_name}) -> {q_name}"

            # Layer 5: Shannon Entropy Packed Payload Detection
            if fname_lower.endswith(RISKY_EXTS) and not any(k in fname_lower for k in TRUSTED_NAME_HINTS):
                entropy = calculate_entropy_from_bytes(buffer_bytes[: 512 * 1024])
                if entropy >= 7.45:
                    reason = f"High Entropy / Packed Payload ({entropy}/8.0)"
                    q_name = self.quarantine_file(file_path, "ZeroDay-Entropy", reason)
                    return f"[ALERT - ENTROPY] {file_path} ({reason}) -> {q_name}"

        except (PermissionError, FileNotFoundError, OSError):
            pass
        return None
