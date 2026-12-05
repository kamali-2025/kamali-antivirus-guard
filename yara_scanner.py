import os
import sys

try:
    import yara_x
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False


def get_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


class YaraRuleEngine:
    """Compiles and runs .yar/.yara rules using VirusTotal's yara-x engine."""

    def __init__(self, rules_dir: str | None = None):
        self.rules_dir = rules_dir or os.path.join(get_base_dir(), "rules")
        os.makedirs(self.rules_dir, exist_ok=True)
        self.compiled_rules = None
        self.loaded_files: list[str] = []
        self.last_error: str | None = None
        self.reload_rules()

    def reload_rules(self) -> tuple[bool, str]:
        """Compile all .yar and .yara files in self.rules_dir."""
        if not YARA_AVAILABLE:
            self.last_error = "yara-x is not installed (run: pip install yara-x)"
            return False, self.last_error

        yar_files = [
            fname for fname in sorted(os.listdir(self.rules_dir))
            if fname.lower().endswith((".yar", ".yara"))
        ]

        if not yar_files:
            self.compiled_rules = None
            self.loaded_files = []
            return True, "No .yar files found in rules/ folder."

        try:
            compiler = yara_x.Compiler()
            for fname in yar_files:
                full_path = os.path.join(self.rules_dir, fname)
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    compiler.new_namespace(os.path.splitext(fname)[0])
                    compiler.add_source(f.read(), origin=fname)

            self.compiled_rules = compiler.build()
            self.loaded_files = yar_files
            self.last_error = None
            return True, f"Compiled {len(self.loaded_files)} YARA-X rule file(s)."
        except Exception as exc:
            self.compiled_rules = None
            self.last_error = f"YARA-X syntax error: {exc}"
            return False, self.last_error

    def scan_file(self, file_path: str, max_bytes: int = 25 * 1024 * 1024) -> dict:
        """
        Scan a single file against compiled YARA-X rules.
        Returns a structured dictionary compatible with Risk Score & MITRE tags.
        """
        if not YARA_AVAILABLE or self.compiled_rules is None:
            return {"matched": False, "matches": [], "risk_boost": 0, "mitre_ids": []}

        try:
            if os.path.getsize(file_path) > max_bytes:
                return {"matched": False, "matches": [], "risk_boost": 0, "mitre_ids": []}
            with open(file_path, "rb") as f:
                data = f.read()
            results = self.compiled_rules.scan(data)
        except Exception:
            return {"matched": False, "matches": [], "risk_boost": 0, "mitre_ids": []}

        parsed_matches = []
        mitre_ids = set()
        total_boost = 0

        for rule in results.matching_rules:
            meta_dict = dict(rule.metadata) if hasattr(rule, "metadata") else {}
            severity = str(meta_dict.get("severity", "HIGH")).upper()
            mitre = str(meta_dict.get("mitre", "")).strip()
            desc = str(meta_dict.get("description", rule.identifier))

            if mitre:
                mitre_ids.add(mitre)

            boost_map = {"CRITICAL": 75, "HIGH": 55, "MEDIUM": 35, "LOW": 15}
            total_boost = max(total_boost, boost_map.get(severity, 50))

            parsed_matches.append({
                "rule": rule.identifier,
                "namespace": getattr(rule, "namespace", "default"),
                "severity": severity,
                "mitre": mitre or "T1027",
                "description": desc,
            })

        return {
            "matched": len(parsed_matches) > 0,
            "matches": parsed_matches,
            "risk_boost": total_boost,
            "mitre_ids": sorted(mitre_ids),
        }
