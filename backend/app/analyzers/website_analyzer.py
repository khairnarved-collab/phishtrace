"""
Website Investigation.

Downloads ONLY the HTML of a page (through the SSRF-safe fetcher) and inspects
its structure. JavaScript is never executed, forms are never submitted,
and no files are downloaded.
"""
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from ..safe_fetch import UnsafeURLError, normalize_url, safe_fetch
from ..scoring import Investigation
from .brands import BRANDS, brands_mentioned, is_official_domain, registrable_domain
from .url_analyzer import add_domain_age, add_threat_intel, analyze_url_static, official_brand_of

SENSITIVE_FIELDS = {
    "financial": r"card|cc-?num|ccnum|cvv|cvc|expir|exp-?date|iban|account.?num|routing|ifsc|sort.?code|upi|pin\b",
    "identity": r"ssn|social|dob|birth|aadhaa?r|pan.?(no|num|card)|passport|national.?id|mother.?maiden",
    "contact": r"phone|mobile|address|zip|postal",
    "otp": r"otp|one.?time|verification.?code|2fa|mfa|token",
}


class PageParser(HTMLParser):
    """Collects the parts of a page that matter for phishing detection."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self._skip = 0
        self.forms = []            # list of {"action","method","inputs":[{type,name}]}
        self._form = None
        self.inputs_outside = []
        self.links = []
        self.iframes = []
        self.scripts_src = []
        self.inline_js = []
        self._in_script = False
        self.meta_refresh = ""
        self.text_parts = []
        self.resources = []        # img/link/script sources

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag in ("style", "noscript"):
            self._skip += 1
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.scripts_src.append(a["src"])
                self.resources.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea"):
            field = {"type": a.get("type", "text" if tag == "input" else tag).lower(),
                     "name": " ".join([a.get("name", ""), a.get("id", ""), a.get("placeholder", ""),
                                       a.get("autocomplete", "")]).lower()}
            (self._form["inputs"] if self._form is not None else self.inputs_outside).append(field)
        elif tag == "a":
            self.links.append(a.get("href", ""))
        elif tag == "iframe":
            self.iframes.append(a)
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = a.get("content", "")
        elif tag in ("img", "link") and (a.get("src") or a.get("href")):
            self.resources.append(a.get("src") or a.get("href"))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in ("style", "noscript"):
            self._skip = max(0, self._skip - 1)
        elif tag == "script":
            self._in_script = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif self._in_script:
            self.inline_js.append(data)
        elif not self._skip:
            self.text_parts.append(data)

    @property
    def text(self):
        return re.sub(r"\s+", " ", " ".join(self.text_parts)).strip()


def _host(u):
    return (urlsplit(u).hostname or "").lower()


def analyze_html(html: str, page_url: str, inv: Investigation):
    """Inspect page HTML. Separate from fetching so it can be unit-tested."""
    page = PageParser()
    try:
        page.feed(html)
    except Exception:
        inv.note("The page HTML is malformed; some checks may be incomplete.")
    host = _host(page_url)
    site_domain = registrable_domain(host)
    official = official_brand_of(host)
    title = re.sub(r"\s+", " ", page.title).strip()
    is_https = page_url.lower().startswith("https://")

    all_inputs = page.inputs_outside + [i for f in page.forms for i in f["inputs"]]
    has_password = any(i["type"] == "password" for i in all_inputs)

    # Which brand does the page claim to be? (title + first part of visible text)
    claimed = [b for b in brands_mentioned(title + " " + page.text[:1500]) if not is_official_domain(host, b)]
    title_brands = [b for b in brands_mentioned(title) if not is_official_domain(host, b)]

    # --- 1. Misleading title ---------------------------------------------
    if title_brands:
        b = title_brands[0]
        inv.check("Website title", "flagged", f'"{title[:80]}"')
        inv.flag(f"Misleading title mentions {b}",
                 f"The page title is '{title[:80]}', presenting itself as {b}, but the site is hosted on "
                 f"'{site_domain}', not an official {b} domain ({', '.join(BRANDS[b][:2])}).", 25, evidence=title[:100])
    elif title and not official and re.search(r"\b(log ?in|sign ?in|verify|verification|suspended|locked|unlock|security check)\b", title, re.I):
        inv.check("Website title", "flagged", f'"{title[:80]}"')
        inv.flag("Security/login themed title",
                 f"The title '{title[:80]}' uses login or account-security wording, common on credential-harvesting pages.",
                 8, evidence=title[:100])
    else:
        inv.check("Website title", "passed", f'"{title[:80]}"' if title else "No title found.")

    # --- 2. Login forms ---------------------------------------------------
    if has_password:
        issues = 0
        if not is_https:
            issues += 1
            inv.flag("Password form on an unencrypted page",
                     "The page asks for a password over plain http://, so it would be sent unencrypted.", 25)
        if claimed and not official:
            issues += 1
            inv.flag(f"Login form imitating {claimed[0]}",
                     f"The page asks for a password while presenting itself as {claimed[0]}, but it is not on an "
                     f"official {claimed[0]} domain. This is the typical pattern of a credential-phishing page.",
                     35, evidence=site_domain)
        if not issues and not official:
            inv.flag("Login form present",
                     "The page contains a password field. That is normal for many sites, but make sure the domain "
                     "is exactly the one you expect before typing a password.", 5)
        inv.check("Login / password forms", "flagged", f"{sum(1 for i in all_inputs if i['type']=='password')} password field(s)")
    else:
        inv.check("Login / password forms", "passed", "No password fields found.")

    # Forms that send data to another domain or by email
    bad_actions = []
    for f in page.forms:
        action = f["action"].strip()
        if action.lower().startswith("mailto:"):
            bad_actions.append(("Form sends data by email",
                                "A form uses 'mailto:' - your data would be emailed to someone, not processed by a real service.", 20, action))
        elif action and not action.startswith(("#", "javascript")):
            target = _host(urljoin(page_url, action))
            if target and registrable_domain(target) != site_domain:
                bad_actions.append(("Form submits to a different domain",
                                    f"A form on {site_domain} sends what you type to '{target}'. Phishing kits often "
                                    "forward stolen data to another server.", 20 if any(i["type"] == "password" for i in f["inputs"]) else 12, action))
    for title_, why, pts, ev in bad_actions[:2]:
        inv.flag(title_, why, pts, evidence=ev[:120])

    # --- 3. Personal / financial data collection ---------------------------
    found = {}
    for field in all_inputs:
        for cat, pat in SENSITIVE_FIELDS.items():
            if re.search(pat, field["name"]):
                found.setdefault(cat, set()).add(field["name"].split()[0] if field["name"].split() else cat)
    if found:
        inv.check("Personal information collection", "flagged", ", ".join(sorted(found)))
        if "financial" in found:
            inv.flag("Collects card or banking details",
                     "The page has fields for card numbers, CVV, bank or UPI details. Only enter these on a "
                     "payment page you reached yourself from the official site.",
                     25 if not official else 5, evidence=", ".join(sorted(found["financial"]))[:100])
        if "identity" in found:
            inv.flag("Collects identity documents/details",
                     "The page asks for identity data (date of birth, national ID, SSN/Aadhaar/PAN). Combined with "
                     "a login form this is a strong identity-theft sign.", 18 if not official else 3,
                     evidence=", ".join(sorted(found["identity"]))[:100])
        if "otp" in found and has_password:
            inv.flag("Asks for password AND one-time code",
                     "Asking for both your password and an OTP on the same page lets attackers bypass two-factor "
                     "authentication in real time.", 15 if not official else 0)
    else:
        inv.check("Personal information collection", "passed", "No sensitive data fields detected.")

    # --- 4. Unusual structure ---------------------------------------------
    struct = []
    links = [l.strip() for l in page.links]
    if len(links) >= 5:
        dead = [l for l in links if l in ("", "#", "#!") or l.lower().startswith("javascript:")]
        if len(dead) / len(links) > 0.6:
            struct.append(("Most links are empty or fake",
                           f"{len(dead)} of {len(links)} links go nowhere ('#'). Phishing kits copy a site's look "
                           "but leave the links non-functional.", 10))
    ext_hosts = [_host(urljoin(page_url, r)) for r in page.resources + links if r]
    brand_refs = {}
    for h in ext_hosts:
        b = official_brand_of(h)
        if b:
            brand_refs[b] = brand_refs.get(b, 0) + 1
    if not official and brand_refs:
        b, n = max(brand_refs.items(), key=lambda kv: kv[1])
        if n >= 5:
            struct.append((f"Page loads content from {b}'s real website",
                           f"{n} images/links point to official {b} servers while the page itself is on "
                           f"{site_domain}. Copying a brand's resources is a common impersonation technique.", 15))
    hidden_iframes = [f for f in page.iframes if re.search(r"display\s*:\s*none|visibility\s*:\s*hidden", f.get("style", ""), re.I)
                      or f.get("width") in ("0", "1") or f.get("height") in ("0", "1")]
    if hidden_iframes:
        struct.append(("Hidden iframe", "The page contains an invisible frame, often used to load malicious content silently.", 10))
    js = "\n".join(page.inline_js)
    if re.search(r"eval\s*\(\s*(unescape|atob|decodeURIComponent|String\.fromCharCode)", js) or re.search(r"[A-Za-z0-9+/=]{400,}", js):
        struct.append(("Obfuscated JavaScript",
                       "The page contains encoded/obfuscated script, which is used to hide malicious behaviour from scanners.", 12))
    if re.search(r"oncontextmenu|event\.button\s*==\s*2|preventDefault\(\).*contextmenu", html, re.I):
        struct.append(("Right-click disabled", "The page tries to block right-click, to stop users inspecting it.", 5))
    if (has_password or found) and len(page.text) < 250:
        struct.append(("Minimal page with a data form",
                       "The page has almost no content other than a form asking for information - typical of a "
                       "single-purpose phishing page.", 8))
    if struct:
        inv.check("Website structure", "flagged", "; ".join(t for t, _, _ in struct))
        for t, why, pts in struct:
            inv.flag(t, why, pts)
    else:
        inv.check("Website structure", "passed", f"{len(links)} links, {len(page.forms)} form(s), nothing unusual.")

    # --- 5. Client-side redirects (detected, NOT followed) ----------------
    client_redirect = ""
    if page.meta_refresh and "url=" in page.meta_refresh.lower():
        client_redirect = page.meta_refresh.split("=", 1)[-1].strip(" '\"")
    m = re.search(r"""(?:window\.|document\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.replace\(\s*["']([^"']+)""", js)
    if m:
        client_redirect = client_redirect or (m.group(1) or m.group(2))
    if client_redirect:
        dest = _host(urljoin(page_url, client_redirect))
        if dest and registrable_domain(dest) != site_domain:
            inv.flag("Page redirects you to another site",
                     f"The page contains a meta-refresh or script that sends visitors to '{dest}' (detected in the "
                     "code - it was not followed). "
                     "Redirect chains are used to hide the final phishing page.", 15, evidence=client_redirect[:120])
    return {"title": title, "forms": len(page.forms), "client_redirect": client_redirect}


def investigate_website(raw_url: str) -> dict:
    url = normalize_url(raw_url)
    inv = Investigation(type="website", target=url)

    # Always analyse the URL text itself (safe, offline)
    analyze_url_static(url, inv)

    try:
        result = safe_fetch(url)
    except UnsafeURLError as exc:
        inv.check("Page content", "unavailable", str(exc))
        inv.note(f"Investigation limited: the website was not accessed. {exc}")
        add_threat_intel(url, inv)
        return inv.build_report()
    except Exception as exc:
        inv.check("Page content", "unavailable", str(exc))
        inv.note("Investigation limited: the website could not be safely reached "
                 f"({exc}). Only the URL text and threat-intelligence checks were performed. "
                 "An unreachable site is NOT proof that it is safe.")
        add_domain_age(_host(url), inv)
        add_threat_intel(url, inv)
        return inv.build_report()

    # --- Server-side redirects (each hop was validated before contacting it) ---
    if result.redirects:
        chain = " -> ".join([result.redirects[0][0]] + [r[1] for r in result.redirects])
        start_dom = registrable_domain(_host(url))
        final_dom = registrable_domain(_host(result.final_url))
        if final_dom != start_dom:
            inv.check("Redirects", "flagged", chain[:300])
            inv.flag("Redirects to a different domain",
                     f"The address you entered ({start_dom}) forwards to a different site ({final_dom}). "
                     "Make sure the final site is the one you expected.", 15, evidence=chain[:200])
            analyze_url_static(result.final_url, inv, label="Final URL: ")
        else:
            inv.check("Redirects", "passed", f"{len(result.redirects)} redirect(s) within the same domain.")
        if len(result.redirects) >= 3:
            inv.flag("Long redirect chain",
                     f"The page went through {len(result.redirects)} redirects before loading.", 8, evidence=chain[:200])
        if url.lower().startswith("https://") and result.final_url.lower().startswith("http://"):
            inv.flag("Redirect downgrades to insecure http",
                     "The site moved you from an encrypted (https) address to an unencrypted (http) one.", 10)
    else:
        inv.check("Redirects", "passed", "No server redirects.")

    if result.tls_error:
        inv.check("TLS certificate", "flagged", result.tls_error)
        inv.flag("Invalid or untrusted security certificate",
                 "The site's HTTPS certificate could not be verified (expired, self-signed or issued for "
                 "another domain). Browsers would show a warning for this site.", 15, evidence=result.tls_error)
    elif result.final_url.lower().startswith("https://"):
        inv.check("TLS certificate", "passed", "Certificate verified successfully.")

    inv.note(f"Fetched {result.final_url} (HTTP {result.status}). Only the HTML was read - "
             "no scripts were run, no forms were submitted and no files were downloaded.")
    if result.truncated:
        inv.note("The page was larger than 1 MB, so only the first 1 MB was analysed.")
    if result.status >= 400:
        inv.note(f"The server answered with HTTP {result.status}; page content checks may be limited.")

    if result.html:
        analyze_html(result.html, result.final_url, inv)
        inv.check("Page content", "passed" if result.status < 400 else "unavailable",
                  f"{len(result.html):,} characters of HTML analysed.")
    else:
        inv.check("Page content", "unavailable",
                  f"The response was not a web page (Content-Type: {result.content_type or 'unknown'}). It was not downloaded.")
        if result.content_type and "html" not in result.content_type:
            inv.flag("Address serves a file instead of a web page",
                     f"The URL returns '{result.content_type}' content (a file download). Unexpected downloads "
                     "from links are a common way to deliver malware.", 15)

    add_domain_age(_host(result.final_url), inv)
    add_threat_intel(result.final_url, inv)
    return inv.build_report()
