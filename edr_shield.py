import os
import re
import threading
import time
import subprocess

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


SUSPICIOUS_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "mshta.exe", "wscript.exe", "cscript.exe"}
SUSPICIOUS_CHILDREN = {"powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}

DANGEROUS_CMD_PATTERNS = [
    (r"vssadmin\s+delete\s+shadows", "T1490 - Shadow Copy Deletion (Ransomware Behavior)"),
    (r"wbadmin\s+delete\s+catalog", "T1490 - Backup Catalog Deletion"),
    (r"bcdedit.*recoveryenabled\s+no", "T1490 - Windows Recovery Disabled"),
    (r"powershell.*(-enc|-encodedcommand)", "T1059.001 - Encoded PowerShell Execution"),
    (r"Set-MpPreference\s+-DisableRealtimeMonitoring", "T1562.001 - Windows Defender Tampering"),
]

CANARY_CONTENT = b"PYTHON_ANTIVIRUS_GUARD_CANARY_DO_NOT_MODIFY_V4"


class BehavioralEDRShield:
    def __init__(self, alert_callback=None):
        self.alert_callback = alert_callback
        self.running = False
        self._thread = None
        self.seen_pids = set()
        self.canary_files = {}

    def _emit(self, level, title, detail, pid=None):
        if self.alert_callback:
            self.alert_callback(level, title, detail, pid)

    def deploy_canaries(self):
        user_home = os.path.expanduser("~")
        folders = [
            os.path.join(user_home, "Desktop"),
            os.path.join(user_home, "Documents"),
            os.path.join(user_home, "Pictures"),
        ]
        deployed = 0
        for folder in folders:
            if not os.path.isdir(folder):
                continue
            for name in ("~00_guard_canary.docx", "~zz_guard_canary.xlsx"):
                path = os.path.join(folder, name)
                try:
                    if not os.path.exists(path):
                        with open(path, "wb") as f:
                            f.write(CANARY_CONTENT)
                        # Set Hidden attribute on Windows
                        subprocess.run(["attrib", "+H", path], capture_output=True)
                    stat = os.stat(path)
                    self.canary_files[path] = (stat.st_size, stat.st_mtime)
                    deployed += 1
                except OSError:
                    pass
        return deployed

    def _check_canaries(self):
        for path, (orig_size, orig_mtime) in list(self.canary_files.items()):
            try:
                if not os.path.exists(path):
                    self._emit("CRITICAL", "RANSOMWARE CANARY DELETED", f"Decoy file removed/encrypted: {path}")
                    with open(path, "wb") as f:
                        f.write(CANARY_CONTENT)
                    subprocess.run(["attrib", "+H", path], capture_output=True)
                    stat = os.stat(path)
                    self.canary_files[path] = (stat.st_size, stat.st_mtime)
                else:
                    stat = os.stat(path)
                    if stat.st_size != orig_size or int(stat.st_mtime) != int(orig_mtime):
                        self._emit("CRITICAL", "RANSOMWARE CANARY TAMPERED", f"Unauthorized encryption/write detected on: {path}")
                        with open(path, "wb") as f:
                            f.write(CANARY_CONTENT)
                        stat = os.stat(path)
                        self.canary_files[path] = (stat.st_size, stat.st_mtime)
            except OSError:
                pass

    def _scan_processes(self):
        if not HAS_PSUTIL:
            return
        for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline"]):
            try:
                pid = proc.info["pid"]
                if pid in self.seen_pids or pid == os.getpid():
                    continue
                self.seen_pids.add(pid)

                name = (proc.info["name"] or "").lower()
                cmdline = " ".join(proc.info["cmdline"] or [])

                # 1. Check Parent -> Child suspicious chains
                if name in SUSPICIOUS_CHILDREN and proc.info["ppid"]:
                    try:
                        parent = psutil.Process(proc.info["ppid"])
                        parent_name = parent.name().lower()
                        if parent_name in SUSPICIOUS_PARENTS:
                            self._emit(
                                "HIGH",
                                "BEHAVIORAL PROCESS CHAIN",
                                f"{parent_name} (PID {parent.pid}) spawned {name} (PID {pid}) | CMD: {cmdline[:120]}",
                                pid=pid,
                            )
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                # 2. Check Command-Line TTPs
                if cmdline:
                    for pattern, label in DANGEROUS_CMD_PATTERNS:
                        if re.search(pattern, cmdline, re.IGNORECASE):
                            self._emit(
                                "CRITICAL",
                                "MALICIOUS COMMAND LINE",
                                f"{label} | Process: {name} (PID {pid})",
                                pid=pid,
                            )
                            break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

    def terminate_process(self, pid):
        if not HAS_PSUTIL or not pid:
            return False, "psutil unavailable or invalid PID"
        try:
            proc = psutil.Process(int(pid))
            proc_name = proc.name()
            proc.terminate()
            proc.wait(timeout=3)
            return True, f"Terminated malicious process {proc_name} (PID {pid})"
        except Exception as exc:
            return False, f"Failed to terminate PID {pid}: {exc}"

    def _loop(self):
        while self.running:
            self._check_canaries()
            self._scan_processes()
            time.sleep(2.0)

    def start(self):
        if self.running:
            return
        count = self.deploy_canaries()
        self.running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return count, HAS_PSUTIL

    def stop(self):
        self.running = False
