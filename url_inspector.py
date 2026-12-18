import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {".zip", ".mov", ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf", ".work"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy"}
TARGET_BRANDS = ["paypal", "microsoft", "apple", "google", "amazon", "netflix", "bank", "chase", "wellsfargo"]
LURE_KEYWORDS = ["login", "verify", "update", "secure", "account", "suspended", "confirm", "billing", "unlock"]

def inspect_url(raw_url: str) -> dict:
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full_lower = url.lower()
    findings = []
    score = 0

    if not host:
        return {"valid": False, "error": "Could not extract a valid hostname."}

    # 1. Protocol check
    if parsed.scheme != "https":
        score += 15
        findings.append(f"[!] Unencrypted scheme ({parsed.scheme}://) instead of https://")

    # 2. '@' symbol credential/host masking
    if "@" in parsed.netloc:
        score += 35
        findings.append("[!] Contains '@' in authority — browsers ignore everything before '@'!")

    # 3. IP address instead of domain
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
        score += 40
        findings.append(f"[!] Host is a raw IP address ({host}) instead of a domain name.")
    except ValueError:
        pass

    # 4. Non-standard port
    if parsed.port and parsed.port not in (80, 443):
        score += 20
        findings.append(f"[!] Uses non-standard port (:{parsed.port}).")

    # 5. Punycode / IDN Homograph check
    if "xn--" in host:
        score += 35
        findings.append("[!] Punycode ('xn--') detected — possible lookalike character (homograph) attack.")

    # 6. Extract root domain & check excessive subdomains
    parts = host.split(".")
    root_domain = ".".join(parts[-2:]) if len(parts) >= 2 and not is_ip else host
    if not is_ip and len(parts) > 3:
        score += 20
        findings.append(f"[!] Deep subdomain nesting ({len(parts) - 2} subdomains) hiding root '{root_domain}'.")

    # 7. URL shortener check
    if root_domain in SHORTENERS:
        score += 25
        findings.append(f"[!] Uses URL shortener ({root_domain}) which masks the final destination.")

    # 8. Suspicious TLD check
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 20
            findings.append(f"[!] High-risk top-level domain ({tld}).")
            break

    # 9. Brand impersonation & lure keyword check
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
        verdict = "HIGH RISK (Likely Phishing)"
    elif score >= 25:
        verdict = "SUSPICIOUS (Verify Carefully)"
    else:
        verdict = "LOW RISK (No obvious red flags)"

    return {
        "valid": True,
        "normalized_url": url,
        "scheme": parsed.scheme,
        "host": host,
        "root_domain": root_domain,
        "path": parsed.path or "/",
        "score": score,
        "verdict": verdict,
        "findings": findings,
    }

def run_cli():
    print("=== OFFLINE PHISHING URL INSPECTOR (UPGRADED) ===")
    while True:
        target = input("\nEnter a URL to inspect (or 'q' to quit): ").strip()
        if target.lower() in {"q", "quit", "exit"}:
            break
        result = inspect_url(target)
        if not result["valid"]:
            print("Error:", result["error"])
            continue

        print(f"\nNormalized URL : {result['normalized_url']}")
        print(f"Full Host      : {result['host']}")
        print(f"True Root      : {result['root_domain']}")
        print(f"Risk Score     : {result['score']}/100 -> {result['verdict']}")
        if result["findings"]:
            print("Red Flags Found:")
            for item in result["findings"]:
                print("  ", item)
        else:
            print("Red Flags Found: None detected.")

if __name__ == "__main__":
    run_cli()
