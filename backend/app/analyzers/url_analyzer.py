"""
URL Investigation.

Looks only at the URL text plus optional WHOIS and threat-intel lookups.
The URL itself is NEVER opened here.
"""
import ipaddress
import re
from urllib.parse import urlsplit, parse_qsl, unquote

from .. import threat_intel, whois_lookup
from ..safe_fetch import normalize_url
from ..scoring import Investigation
from .brands import (BRANDS, MISLEADING_WORDS, SUSPICIOUS_TLDS, URL_SHORTENERS,
                     brands_mentioned, is_official_domain, lookalike_brand, registrable_domain)


def _host_is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        # also catch decimal / hex encoded IPs such as http://3232235777 or 0x7f000001
        return bool(re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host))


def official_brand_of(host: str):
    """If the host belongs to a known brand's official domain, return that brand."""
    for brand in BRANDS:
        if is_official_domain(host, brand):
            return brand
    return None


def analyze_url_static(url: str, inv: Investigation, label: str = ""):
    """
    Run all offline checks on a URL and add results to `inv`.
    `label` prefixes titles (used when checking links inside emails/websites).
    """
    p = label  # short alias for title prefix
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    scheme = parts.scheme.lower()
    official = official_brand_of(host)

    # 1. HTTPS -------------------------------------------------------------
    if scheme == "https":
        inv.check(f"{p}Uses HTTPS", "passed", "Connection would be encrypted. (Note: phishing sites can also use HTTPS.)")
    else:
        inv.check(f"{p}Uses HTTPS", "flagged", "The URL uses unencrypted http://")
        inv.flag(f"{p}No HTTPS encryption",
                 "The link uses http:// instead of https://. Data sent to this page is not encrypted, "
                 "and legitimate login or payment pages almost always use HTTPS.", 10, evidence=url[:120])

    # 2. IP address instead of a domain -----------------------------------
    if _host_is_ip(host):
        inv.check(f"{p}Domain name used (not IP)", "flagged", f"Host is a raw IP address: {host}")
        inv.flag(f"{p}IP address used instead of a domain",
                 "Real organisations use domain names. A raw IP address hides who owns the site "
                 "and is a common trick in phishing links.", 25, evidence=host)
    else:
        inv.check(f"{p}Domain name used (not IP)", "passed", host)

    # 3. Suspicious characters --------------------------------------------
    char_issues = []
    if "@" in (parts.netloc or ""):
        char_issues.append(("'@' symbol in address",
                            "Everything before '@' in a URL is ignored by the browser, so "
                            "'https://paypal.com@evil.com' really opens evil.com.", 25))
    if "xn--" in host:
        char_issues.append(("Punycode (internationalised) domain",
                            "The domain uses 'xn--' encoding, which can display letters that look "
                            "identical to normal ones (e.g. Cyrillic 'а' instead of Latin 'a').", 20))
    if any(ord(ch) > 127 for ch in unquote(parts.netloc)):
        char_issues.append(("Non-English characters in domain",
                            "The domain contains special Unicode characters that may imitate a real brand.", 20))
    if host.count("-") >= 3:
        char_issues.append(("Many hyphens in domain",
                            "Domains like 'secure-login-paypal-verify.com' use hyphens to look official.", 8))
    if "//" in (parts.path or ""):
        char_issues.append(("Double slash in path",
                            "A '//' inside the path is often used to hide a redirect to another site.", 6))
    if len(re.findall(r"%[0-9a-fA-F]{2}", url)) > 10:
        char_issues.append(("Heavy URL encoding",
                            "Many %XX encoded characters can be used to hide the real content of a link.", 5))
    if char_issues:
        inv.check(f"{p}Suspicious characters", "flagged", "; ".join(t for t, _, _ in char_issues))
        for title, why, pts in char_issues:
            inv.flag(f"{p}{title}", why, pts, evidence=host)
    else:
        inv.check(f"{p}Suspicious characters", "passed", "No '@', punycode, unicode tricks or excessive hyphens.")

    # 4. Misleading words and brand impersonation --------------------------
    if official:
        inv.check(f"{p}Brand impersonation", "passed", f"Host belongs to the official {official} domain.")
        inv.check(f"{p}Misleading words in domain", "passed", "Official brand domain - keyword check not applied.")
    elif not _host_is_ip(host):
        words = [w for w in MISLEADING_WORDS if w in host]
        if words:
            inv.check(f"{p}Misleading words in domain", "flagged", ", ".join(words[:6]))
            inv.flag(f"{p}Misleading words in domain",
                     f"The domain contains words like {', '.join(repr(w) for w in words[:4])} that are "
                     "designed to make it look like an official security or login page.",
                     min(20, 8 + 4 * (len(words) - 1)), evidence=host)
        else:
            inv.check(f"{p}Misleading words in domain", "passed", "None found.")

        mentioned = brands_mentioned(host)
        look = lookalike_brand(host)
        if mentioned:
            b = mentioned[0]
            inv.check(f"{p}Brand impersonation", "flagged", f"Mentions '{b}' but is not on {b}'s official domain.")
            inv.flag(f"{p}Possible brand impersonation ({b})",
                     f"The address contains the brand name '{b}', but the real domain is "
                     f"'{registrable_domain(host)}', not an official {b} domain "
                     f"({', '.join(BRANDS[b][:2])}). Attackers put brand names in subdomains or "
                     "domains to trick people.", 30, evidence=host)
        elif look:
            b, lbl = look
            inv.check(f"{p}Brand impersonation", "flagged", f"'{lbl}' looks like '{b}'.")
            inv.flag(f"{p}Look-alike domain ({b})",
                     f"'{lbl}' is spelled almost exactly like '{b}' (a typo-squatting or character "
                     "swap trick, e.g. 'paypa1' or 'rnicrosoft').", 35, evidence=host)
        else:
            inv.check(f"{p}Brand impersonation", "passed", "No known brand names or look-alikes detected.")

    # 5. Domain structure ---------------------------------------------------
    if not _host_is_ip(host):
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in SUSPICIOUS_TLDS:
            inv.check(f"{p}Domain extension", "flagged", f".{tld}")
            inv.flag(f"{p}Frequently abused domain extension (.{tld})",
                     f"The .{tld} extension is cheap or free and is heavily used for spam and phishing. "
                     "This alone is not proof, but it adds risk.", 10, evidence=host)
        else:
            inv.check(f"{p}Domain extension", "passed", f".{tld}" if tld else "n/a")

        sub_levels = len(host.split(".")) - len(registrable_domain(host).split("."))
        if sub_levels >= 3:
            inv.flag(f"{p}Many subdomain levels",
                     f"The host has {sub_levels} subdomain levels. Long chains like "
                     "'paypal.com.secure.verify.example.com' hide the real domain at the end.", 10, evidence=host)

        if registrable_domain(host) in URL_SHORTENERS:
            inv.check(f"{p}Link shortener", "flagged", registrable_domain(host))
            inv.flag(f"{p}Link shortener hides the destination",
                     "Short links (bit.ly, tinyurl, ...) hide where they really lead. Expand them with a "
                     "preview service before trusting them.", 12, evidence=host)

    try:
        port = parts.port
    except ValueError:
        port = None
    if port and port not in (80, 443):
        inv.flag(f"{p}Non-standard port ({port})",
                 "Normal websites do not need a special port number. Unusual ports are common on "
                 "temporary or compromised servers.", 8, evidence=str(port))

    # 6. Length and parameters ---------------------------------------------
    param_issues = []
    if len(url) > 200:
        param_issues.append(("Extremely long URL", f"The URL is {len(url)} characters long; long URLs are used to hide the real domain or payload.", 10))
    elif len(url) > 100:
        param_issues.append(("Long URL", f"The URL is {len(url)} characters long.", 4))
    params = parse_qsl(parts.query, keep_blank_values=True)
    if len(parts.query) > 150 or len(params) > 8:
        param_issues.append(("Unusually long query parameters",
                             f"{len(params)} parameters / {len(parts.query)} characters of query data.", 6))
    redirect_params = [k for k, v in params if re.match(r"(https?:|//|www\.)", unquote(v), re.I)]
    if redirect_params:
        param_issues.append(("Embedded redirect URL in parameters",
                             f"Parameter(s) {', '.join(redirect_params[:3])} contain another web address. This is used "
                             "for 'open redirect' tricks where a trusted site forwards you to a malicious one.", 12))
    sensitive = [k for k, _ in params if re.search(r"pass|pwd|ssn|card|cvv|pin|otp", k, re.I)]
    if sensitive:
        param_issues.append(("Sensitive data in URL parameters",
                             f"Parameter(s) {', '.join(sensitive[:3])} look like they carry passwords or card data.", 10))
    if re.search(r"\.(exe|scr|bat|cmd|msi|js|vbs|apk|jar|zip|rar|iso)$", parts.path or "", re.I):
        param_issues.append(("Link points to a downloadable file",
                             "The URL ends in an executable/archive extension. Opening it could download malware.", 15))
    if param_issues:
        inv.check(f"{p}URL length and parameters", "flagged", "; ".join(t for t, _, _ in param_issues))
        for title, why, pts in param_issues:
            inv.flag(f"{p}{title}", why, pts)
    else:
        inv.check(f"{p}URL length and parameters", "passed", f"{len(url)} characters, {len(params)} parameter(s).")


def add_threat_intel(url: str, inv: Investigation, label: str = ""):
    """Query external threat databases (only if API keys are configured)."""
    for res in threat_intel.check_all(url):
        if res["status"] == "match":
            inv.check(f"{label}Threat intel: {res['source']}", "flagged", res["detail"])
            inv.flag(f"{label}CONFIRMED: listed by {res['source']}",
                     f"{res['source']} reports this URL as dangerous. {res['detail']} "
                     "This is a confirmed threat-intelligence match, not just a rule-based suspicion.",
                     60, kind="threat_intel", evidence=url[:120])
        elif res["status"] == "clean":
            inv.check(f"{label}Threat intel: {res['source']}", "passed", res["detail"])
        else:
            inv.check(f"{label}Threat intel: {res['source']}", "unavailable", res["detail"])


def add_domain_age(host: str, inv: Investigation):
    if _host_is_ip(host):
        inv.check("Domain age (WHOIS)", "skipped", "Not applicable to IP addresses.")
        return
    domain = registrable_domain(host)
    info = whois_lookup.domain_age_days(domain)
    if info["status"] != "ok":
        inv.check("Domain age (WHOIS)", "unavailable", info["detail"])
        return
    age = info["age_days"]
    if age < 30:
        inv.check("Domain age (WHOIS)", "flagged", info["detail"])
        inv.flag("Newly registered domain",
                 f"{domain} was registered only {age} days ago. Most phishing domains are used "
                 "within days or weeks of registration.", 25, evidence=info.get("created", ""))
    elif age < 180:
        inv.check("Domain age (WHOIS)", "flagged", info["detail"])
        inv.flag("Recently registered domain",
                 f"{domain} is less than 6 months old ({age} days). Young domains deserve extra caution.",
                 10, evidence=info.get("created", ""))
    else:
        inv.check("Domain age (WHOIS)", "passed", info["detail"])


def investigate_url(raw_url: str) -> dict:
    """Full URL investigation (offline rules + WHOIS + threat intel)."""
    url = normalize_url(raw_url)
    inv = Investigation(type="url", target=url)
    if "://" not in raw_url.strip():
        inv.note("No scheme was given, so 'http://' was assumed for analysis.")
    analyze_url_static(url, inv)
    add_domain_age((urlsplit(url).hostname or "").lower(), inv)
    add_threat_intel(url, inv)
    if not threat_intel.any_configured():
        inv.note("Threat intelligence APIs are not configured, so only rule-based checks were used. "
                 "See the README to add free Google Safe Browsing / VirusTotal keys.")
    inv.note("The URL was analysed as text only - it was never opened or visited.")
    return inv.build_report()
