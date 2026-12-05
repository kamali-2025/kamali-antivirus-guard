import ipaddress
import socket
import subprocess
import urllib.request

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

SUSPICIOUS_PORTS = {4444, 5555, 1337, 31337, 6666, 6667, 6668, 6669, 9001, 9050, 12345}
HIGH_RISK_NET_PROCS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe",
    "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
    "certutil.exe", "bitsadmin.exe", "msiexec.exe"
}

FEODO_C2_FEED = "https://abuse.ch"


class NetworkC2Monitor:
    def __init__(self):
        self.malicious_ips = {
            "185.220.101.1",  # Sample known bad indicator
            "45.155.205.233",
        }
        self.feed_status = "Local C2 rules active"

    def refresh_c2_feed(self, timeout=5):
        try:
            req = urllib.request.Request(
                FEODO_C2_FEED,
                headers={"User-Agent": "PythonAntivirusGuard-SOC/4.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                lines = resp.read().decode("utf-8", errors="ignore").splitlines()
                ips = {
                    line.strip()
                    for line in lines
                    if line.strip() and not line.strip().startswith("#")
                }
                if ips:
                    self.malicious_ips.update(ips)
                    self.feed_status = f"Live Abuse.ch C2 Feed ({len(self.malicious_ips)} IPs)"
                    return True, self.feed_status
        except Exception:
            pass
        self.feed_status = f"Offline C2 Rules ({len(self.malicious_ips)} IPs)"
        return False, self.feed_status

    def _is_private_ip(self, ip):
        try:
            return ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback
        except ValueError:
            return True

    def get_active_connections(self):
        if not HAS_PSUTIL:
            return []
        results = []
        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr:
                continue
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port
            if self._is_private_ip(remote_ip):
                continue

            pid = conn.pid or 0
            proc_name = "System"
            if pid:
                try:
                    proc_name = psutil.Process(pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = "Restricted"

            risk = "CLEAN"
            reasons = []
            if remote_ip in self.malicious_ips:
                risk = "CRITICAL"
                reasons.append("Known C2 Threat Feed Match")
            if remote_port in SUSPICIOUS_PORTS:
                risk = "CRITICAL" if risk == "CRITICAL" else "HIGH"
                reasons.append(f"Suspicious C2 Port ({remote_port})")
            if proc_name.lower() in HIGH_RISK_NET_PROCS:
                risk = "CRITICAL" if risk == "CRITICAL" else "HIGH"
                reasons.append(f"LOLBin Outbound Traffic ({proc_name})")

            results.append({
                "pid": pid,
                "process": proc_name,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "status": conn.status,
                "risk": risk,
                "reason": ", ".join(reasons) if reasons else "Standard Outbound Traffic",
            })

        order = {"CRITICAL": 0, "HIGH": 1, "CLEAN": 2}
        results.sort(key=lambda x: (order.get(x["risk"], 3), x["process"].lower()))
        return results

    def block_ip_firewall(self, ip_address):
        try:
            ipaddress.ip_address(ip_address)
        except ValueError:
            return False, f"Invalid IP address: {ip_address}"

        rule_name = f"PyAntivirusGuard_Block_{ip_address}"
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            "dir=out",
            "action=block",
            f"remoteip={ip_address}",
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                return True, f"Windows Firewall blocked outbound traffic to {ip_address}"
            return False, f"Run as Administrator to block via Firewall ({res.stderr.strip() or 'Access denied'})"
        except Exception as exc:
            return False, f"Firewall error: {exc}"
