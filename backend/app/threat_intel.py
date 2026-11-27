"""
Optional threat intelligence lookups.

* Google Safe Browsing (free API key) - checks a URL against Google's lists of
  phishing, malware and unwanted-software sites.
* VirusTotal (free API key) - checks how many security vendors flag the URL.

Both are OPTIONAL. If no key is configured, the check is reported as
"unavailable" - it is never silently treated as "safe".

Each function returns a dict:
    {"source": str, "status": "match" | "clean" | "unavailable", "detail": str}
"""
import base64
import json

import certifi
import urllib3

from . import config

_http = urllib3.PoolManager(
    cert_reqs="CERT_REQUIRED",
    ca_certs=certifi.where(),
    timeout=urllib3.Timeout(total=config.EXTERNAL_API_TIMEOUT_SECONDS),
    retries=False,
)


def check_google_safe_browsing(url: str) -> dict:
    source = "Google Safe Browsing"
    if not config.GOOGLE_SAFE_BROWSING_API_KEY:
        return {"source": source, "status": "unavailable",
                "detail": "Not configured - add GOOGLE_SAFE_BROWSING_API_KEY to backend/.env to enable."}
    body = {
        "client": {"clientId": "phishtrace", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = _http.request(
            "POST",
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            fields=None,
            body=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     "X-Goog-Api-Key": config.GOOGLE_SAFE_BROWSING_API_KEY},
        )
        if resp.status != 200:
            return {"source": source, "status": "unavailable", "detail": f"API returned HTTP {resp.status}."}
        data = json.loads(resp.data or b"{}")
        matches = data.get("matches", [])
        if matches:
            types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
            return {"source": source, "status": "match", "detail": "Listed as: " + ", ".join(types)}
        return {"source": source, "status": "clean", "detail": "Not found in Google Safe Browsing lists."}
    except Exception as exc:  # network errors, timeouts, bad JSON
        return {"source": source, "status": "unavailable", "detail": f"Lookup failed ({exc.__class__.__name__})."}


def check_virustotal(url: str) -> dict:
    source = "VirusTotal"
    if not config.VIRUSTOTAL_API_KEY:
        return {"source": source, "status": "unavailable",
                "detail": "Not configured - add VIRUSTOTAL_API_KEY to backend/.env to enable."}
    # VirusTotal identifies a URL by its unpadded url-safe base64 encoding
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        resp = _http.request("GET", f"https://www.virustotal.com/api/v3/urls/{url_id}",
                             headers={"x-apikey": config.VIRUSTOTAL_API_KEY})
        if resp.status == 404:
            return {"source": source, "status": "clean",
                    "detail": "URL has not been analysed by VirusTotal before (no verdict available)."}
        if resp.status != 200:
            return {"source": source, "status": "unavailable", "detail": f"API returned HTTP {resp.status}."}
        stats = json.loads(resp.data)["data"]["attributes"]["last_analysis_stats"]
        malicious, suspicious = stats.get("malicious", 0), stats.get("suspicious", 0)
        if malicious >= 2:
            return {"source": source, "status": "match",
                    "detail": f"{malicious} security vendors flagged this URL as malicious."}
        return {"source": source, "status": "clean",
                "detail": f"{malicious} malicious / {suspicious} suspicious vendor verdicts (below the 2-vendor threshold)."}
    except Exception as exc:
        return {"source": source, "status": "unavailable", "detail": f"Lookup failed ({exc.__class__.__name__})."}


def check_all(url: str) -> list:
    return [check_google_safe_browsing(url), check_virustotal(url)]


def any_configured() -> bool:
    return bool(config.GOOGLE_SAFE_BROWSING_API_KEY or config.VIRUSTOTAL_API_KEY)
