import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {".zip", ".mov", ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf", ".work"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy"}
TARGET_BRANDS = ["paypal", "microsoft", "apple", "google", "amazon", "netflix", "bank", "chase", "wellsfargo"]
LURE_KEYWORDS = ["login", "verify", "update", "secure", "account", "suspended", "confirm", "billing", "unlock"]
DANGEROUS_EXTENSIONS = {
    ".exe": "Windows Executable (high malware risk)",
    ".msi": "Windows Installer package",
    ".bat": "Windows Batch script",
    ".ps1": "PowerShell script",
    ".scr": "Windows Screensaver executable",
    ".vbs": "VBScript file",
    ".iso": "Disk image (often used to bypass security warnings)",
    ".zip": "Archive file (can conceal malware payloads)",
    ".mobileconfig": "iOS Configuration Profile (can alter iPhone network/MDM settings)",
    ".ipa": "iOS App package (sideloading risk)",
}

def normalize_defanged_url(raw_url: str) -> tuple[str, bool]:
    cleaned = raw_url.strip()
    was_defanged = False

    if re.search(r"hxxps?://|\[\.\]|\(dot\)|\[@\]", cleaned, re.IGNORECASE):
        was_defanged = True
        cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
        cleaned = cleaned.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
        cleaned = cleaned.replace("[@]", "@")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = "http://" + cleaned

    return cleaned, was_defanged

def inspect_url(raw_url: str) -> dict:
    url, was_defanged = normalize_defanged_url(raw_url)
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        return {"valid": False, "error": f"Invalid URL format: {exc}"}

    host = (parsed.hostname or "").lower()
    path_lower = (parsed.path or "").lower()
    full_lower = url.lower()
    findings = []
    score = 0

    if not host:
        return {"valid": False, "error": "Could not extract a valid hostname."}

    if was_defanged:
        findings.append("[i] Defanged URL detected and safely normalized for offline analysis.")

    if parsed.scheme != "https":
        score += 15
        findings.append(f"[!] Unencrypted scheme ({parsed.scheme}://) instead of https://")

    if "@" in parsed.netloc:
        score += 35
        findings.append("[!] Contains '@' in authority — browsers ignore everything before '@'!")

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
        score += 40
        findings.append(f"[!] Host is a raw IP address ({host}) instead of a domain name.")
    except ValueError:
        pass

    if parsed.port and parsed.port not in (80, 443):
        score += 20
        findings.append(f"[!] Uses non-standard port (:{parsed.port}).")

    if "xn--" in host:
        score += 35
        findings.append("[!] Punycode ('xn--') detected — possible lookalike character (homograph) attack.")

    parts = host.split(".")
    root_domain = ".".join(parts[-2:]) if len(parts) >= 2 and not is_ip else host
    if not is_ip and len(parts) > 3:
        score += 20
        findings.append(f"[!] Deep subdomain nesting ({len(parts) - 2} subdomains) hiding root '{root_domain}'.")

    if root_domain in SHORTENERS:
        score += 25
        findings.append(f"[!] Uses URL shortener ({root_domain}) which masks the final destination.")

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 20
            findings.append(f"[!] High-risk top-level domain ({tld}).")
            break

    for ext, desc in DANGEROUS_EXTENSIONS.items():
        if path_lower.endswith(ext):
            score += 45
            findings.append(f"[!!] Direct file download ({ext}): {desc}")
            break

    for brand in TARGET_BRANDS:
        if brand in host and not root_domain.startswith(brand + "."):
            score += 35
            findings.append(f"[!] Brand name '{brand}' appears in URL, but true root domain is '{root_domain}'.")

    matched_lures = [kw for kw in LURE_KEYWORDS if kw in full_lower]
    if matched_lures:
        score += min(20, len(matched_lures) * 7)
        findings.append(f"[!] Contains urgent/lure keywords: {', '.join(matched_lures)}")

    score = min(score, 100)
    if score >= 60:
        verdict = "HIGH RISK (Likely Phishing / Malware)"
    elif score >= 25:
        verdict = "SUSPICIOUS (Verify Carefully)"
    else:
        verdict = "LOW RISK (No obvious red flags)"

    return {
        "valid": True,
        "normalized_url": url,
        "host": host,
        "root_domain": root_domain,
        "score": score,
        "verdict": verdict,
        "findings": findings,
    }

def decode_qr_image(image_path: str) -> dict:
    """Decodes a QR code image offline using OpenCV (cv2) and runs inspect_url on any link found."""
    try:
        import cv2
    except ImportError:
        return {"valid": False, "error": "Install opencv-python (`pip install opencv-python`) to scan QR images."}

    img = cv2.imread(image_path)
    if img is None:
        return {"valid": False, "error": "Could not load the selected image file."}

    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    if not data:
        return {"valid": False, "error": "No readable QR code found in this image."}

    if re.match(r"^(hxxps?|https?|www\.)", data.strip(), re.IGNORECASE):
        res = inspect_url(data.strip())
        res["qr_raw"] = data.strip()
        return res

    return {
        "valid": True,
        "normalized_url": data.strip(),
        "host": "QR Text Payload",
        "root_domain": "Non-URL QR",
        "score": 15,
        "verdict": "INFO (QR contains plain text, not a URL)",
        "findings": [f"[i] QR Payload: {data.strip()}"],
    }

def inspect_email_file(file_path: str) -> dict:
    """Inspects raw email headers (.eml / .txt) for SPF/DKIM/DMARC failures and From/Reply-To spoofing."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception as exc:
        return {"valid": False, "error": f"Could not read file: {exc}"}

    findings = []
    score = 0
    lower = content.lower()

    if "spf=fail" in lower or "spf=softfail" in lower:
        score += 35
        findings.append("[!] SPF authentication failed — sender IP is not authorized for this domain.")
    if "dkim=fail" in lower:
        score += 35
        findings.append("[!] DKIM signature failed — email headers or body may have been altered.")
    if "dmarc=fail" in lower:
        score += 35
        findings.append("[!] DMARC policy check failed — high likelihood of domain spoofing.")

    from_match = re.search(r"^From:\s*.*@([a-zA-Z0-9.-]+)", content, re.MULTILINE | re.IGNORECASE)
    reply_match = re.search(r"^Reply-To:\s*.*@([a-zA-Z0-9.-]+)", content, re.MULTILINE | re.IGNORECASE)
    if from_match and reply_match:
        from_dom = from_match.group(1).lower()
        reply_dom = reply_match.group(1).lower()
        if from_dom != reply_dom:
            score += 30
            findings.append(f"[!] Domain mismatch: 'From' is @{from_dom} but 'Reply-To' routes to @{reply_dom}.")

    urls = re.findall(r"https?://[^\s<>\"']+", content)
    if urls:
        findings.append(f"[i] Found {len(urls)} link(s) inside email. Top link: {urls[0]}")
        top_url_res = inspect_url(urls[0])
        if top_url_res.get("valid") and top_url_res["score"] > 0:
            score += top_url_res["score"]
            findings.extend(top_url_res["findings"])

    score = min(score, 100)
    verdict = "HIGH RISK (Spoofed / Phishing Email)" if score >= 60 else ("SUSPICIOUS (Check Sender)" if score >= 25 else "LOW RISK (Headers Look Clean)")
    return {
        "valid": True,
        "normalized_url": file_path,
        "host": from_match.group(1) if from_match else "Unknown Sender",
        "root_domain": reply_match.group(1) if reply_match else (from_match.group(1) if from_match else "Email Header"),
        "score": score,
        "verdict": verdict,
        "findings": findings,
    }
