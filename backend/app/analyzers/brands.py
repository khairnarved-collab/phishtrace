"""
Brand and keyword data used by all analyzers.

BRANDS maps a brand keyword to the official domains that brand really uses.
If a URL/email mentions "paypal" but is NOT on paypal.com, that is a strong
sign of impersonation. Add your own brands here - it is just a dictionary.
"""
import re

BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "apple": ["apple.com", "icloud.com", "me.com"],
    "icloud": ["icloud.com", "apple.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "hotmail.com"],
    "office365": ["office.com", "microsoft.com", "microsoftonline.com"],
    "outlook": ["outlook.com", "live.com", "microsoft.com", "office.com"],
    "google": ["google.com", "gmail.com", "youtube.com", "google.co.in"],
    "gmail": ["gmail.com", "google.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "linkedin": ["linkedin.com"],
    "twitter": ["twitter.com", "x.com"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "adobe": ["adobe.com"],
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citi.com", "citibank.com"],
    "hsbc": ["hsbc.com", "hsbc.co.uk", "hsbc.co.in"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "irs": ["irs.gov"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
}

# Words often added to fake domains to make them look official
MISLEADING_WORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "banking", "webscr", "support", "helpdesk",
    "wallet", "unlock", "suspended", "billing", "invoice", "recover", "auth",
    "password", "validate", "alert", "official", "service",
]

# Top-level domains frequently abused because they are cheap or free
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "ml", "cf", "tk", "ga",
    "work", "rest", "fit", "loan", "men", "kim", "support", "cam", "icu", "buzz",
    "monster", "quest", "sbs", "cfd",
}

# Link shorteners hide the real destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "tiny.cc", "shorturl.at", "rb.gy", "s.id", "t.ly",
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "mail.com",
    "protonmail.com", "proton.me", "gmx.com", "yandex.com", "icloud.com", "zoho.com",
    "rediffmail.com", "live.com",
}

# Characters that look like other characters (used in look-alike domains)
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def registrable_domain(host: str) -> str:
    """
    Very small approximation of the 'registered domain':
    login.secure.paypal.com -> paypal.com, shop.amazon.co.uk -> amazon.co.uk
    """
    host = (host or "").lower().strip(".")
    labels = host.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"}:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_official_domain(host: str, brand: str) -> bool:
    host = (host or "").lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in BRANDS.get(brand, []))


def levenshtein(a: str, b: str) -> int:
    """Edit distance between two strings (how many single-letter edits apart)."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brands_mentioned(text: str) -> list:
    """Brand keywords that appear in a piece of text (domain, title, etc.)."""
    t = re.sub(r"[^a-z0-9]", "", (text or "").lower())
    found = []
    for brand in BRANDS:
        # short brands (ups, irs, sbi, dhl) must be whole words to avoid false matches
        if len(brand) <= 4:
            if re.search(rf"(^|[^a-z]){brand}([^a-z]|$)", (text or "").lower()):
                found.append(brand)
        elif brand in t:
            found.append(brand)
    return found


def lookalike_brand(host: str):
    """
    Detect look-alike domains such as paypa1.com, rnicrosoft.com, amaz0n.com.
    Returns (brand, normalised_label) or None.
    """
    host = (host or "").lower()
    main_label = registrable_domain(host).split(".")[0]
    # check the whole label and each hyphen-separated part (amaz0n-prizes -> amaz0n)
    candidates = [main_label] + [t for t in main_label.split("-") if t != main_label]
    for label in candidates:
        normalised = label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
        for brand in BRANDS:
            if len(brand) < 5 or is_official_domain(host, brand):
                continue
            if normalised == brand and label != brand:
                return brand, label             # digit/letter swap, e.g. paypa1
            # one-letter typos only for longer brands (avoids "stream" ~ "steam", "phase" ~ "chase")
            if label != brand and len(brand) >= 6 and label[0] == brand[0] and levenshtein(label, brand) == 1:
                return brand, label             # one letter off, e.g. paypall
    return None
