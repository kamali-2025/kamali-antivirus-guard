import hashlib, json, urllib.error, urllib.request

def compute_sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def lookup_threat_intel(sha256_hash: str, timeout: int = 8) -> dict:
    url = f"https://hashlookup.circl.lu/lookup/sha256/{sha256_hash}"
    req = urllib.request.Request(url, headers={"User-Agent": "PythonAntivirusGuard-SOC/3.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            fname = data.get("FileName") or "Verified Known Software"
            vendor = data.get("OpSystemCode") or data.get("ProductCode") or "CIRCL NSRL"
            return {"ok": True, "known_good": True, "status": f"VERIFIED CLEAN ({fname} - Source: {vendor})", "raw": data}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"ok": True, "known_good": False, "status": "UNKNOWN HASH (Not in CIRCL known-good database - treat with caution)", "raw": {}}
        return {"ok": False, "known_good": False, "status": f"Intel HTTP {e.code}", "raw": {}}
    except Exception as exc:
        return {"ok": False, "known_good": False, "status": f"Lookup error: {exc}", "raw": {}}
