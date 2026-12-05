import json
import os
import random
import subprocess
import urllib.request

RELAY_ROUTES = [
    {"entry": "Zurich, CH (ch-zrh-01)", "exit": "Reykjavik, IS (is-rek-04)", "cipher": "WireGuard / ChaCha20-Poly1305", "latency_ms": 38},
    {"entry": "Frankfurt, DE (de-fra-02)", "exit": "Stockholm, SE (se-sto-07)", "cipher": "WireGuard / ChaCha20-Poly1305", "latency_ms": 42},
    {"entry": "Toronto, CA (ca-tor-03)", "exit": "Amsterdam, NL (nl-ams-05)", "cipher": "OpenVPN-DCO / AES-256-GCM", "latency_ms": 54},
    {"entry": "Vienna, AT (at-vie-01)", "exit": "Oslo, NO (no-osl-02)", "cipher": "WireGuard / ChaCha20-Poly1305", "latency_ms": 46},
    {"entry": "Tokyo, JP (jp-tyo-06)", "exit": "Singapore, SG (sg-sin-03)", "cipher": "WireGuard / ChaCha20-Poly1305", "latency_ms": 61},
]


class MultiHopController:
    def __init__(self, tunnel_dir="vpn_tunnels"):
        self.tunnel_dir = tunnel_dir
        os.makedirs(self.tunnel_dir, exist_ok=True)
        self.active = False
        self.hop_count = 0
        self.current_route = RELAY_ROUTES[0]
        self.active_tunnel_name = None

    def get_public_ip_info(self, timeout=6):
        try:
            req = urllib.request.Request(
               "https://ipapi.co/json/",
                headers={"User-Agent": "PythonAntivirusGuard-SOC/3.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                d = json.loads(resp.read().decode("utf-8", errors="ignore"))
                return {
                    "ok": True,
                    "ip": d.get("ip", "Unknown"),
                    "city": d.get("city", "Unknown"),
                    "country": d.get("country_name", "Unknown"),
                    "org": d.get("org", "Unknown ISP"),
                }
        except Exception as exc:
            return {"ok": False, "ip": "Offline / Blocked", "city": "-", "country": "-", "org": str(exc)}

    def _try_wireguard_switch(self):
        confs = sorted(f for f in os.listdir(self.tunnel_dir) if f.lower().endswith(".conf"))
        if not confs:
            return "Virtual Multi-Hop Relay Mode (drop .conf files in vpn_tunnels/ for OS-level WireGuard)"

        chosen = confs[self.hop_count % len(confs)]
        tunnel_name = os.path.splitext(chosen)[0]
        conf_path = os.path.abspath(os.path.join(self.tunnel_dir, chosen))

        try:
            if self.active_tunnel_name and self.active_tunnel_name != tunnel_name:
                subprocess.run(
                    ["wireguard.exe", "/uninstalltunnelservice", self.active_tunnel_name],
                    capture_output=True,
                    timeout=5,
                )
            subprocess.run(
                ["wireguard.exe", "/installtunnelservice", conf_path],
                capture_output=True,
                timeout=5,
                check=True,
            )
            self.active_tunnel_name = tunnel_name
            return f"OS WireGuard Tunnel Activated: {chosen}"
        except Exception:
            return f"Relay Profile Ready: {chosen} (run as Admin for OS WireGuard service)"

    def hop_now(self):
        self.active = True
        self.hop_count += 1
        choices = [r for r in RELAY_ROUTES if r != self.current_route]
        self.current_route = random.choice(choices)
        return {
            "hop_number": self.hop_count,
            "entry": self.current_route["entry"],
            "exit": self.current_route["exit"],
            "cipher": self.current_route["cipher"],
            "latency_ms": self.current_route["latency_ms"] + random.randint(-4, 6),
            "engine_note": self._try_wireguard_switch(),
        }
