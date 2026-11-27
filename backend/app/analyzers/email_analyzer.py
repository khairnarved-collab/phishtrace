"""
Email Investigation.

Uses simple Natural Language Processing (tokenising text and matching phrase
patterns) plus header and link analysis. Nothing in the email is opened,
executed or clicked - links are analysed as text only.
"""
import html
import re
from email.utils import parseaddr
from urllib.parse import urlsplit

from .. import threat_intel
from ..config import MAX_EMAIL_LENGTH
from ..scoring import Investigation
from .brands import (BRANDS, FREE_EMAIL_PROVIDERS, brands_mentioned, is_official_domain,
                     lookalike_brand, registrable_domain)
from .url_analyzer import add_threat_intel, analyze_url_static

# ---------------------------------------------------------------------------
# Phrase patterns for each category. Each pattern is a regular expression.
# base = points for the first match, extra = points per additional match, cap = max.
# ---------------------------------------------------------------------------
CATEGORIES = {
    "urgency": {
        "title": "Urgent or pressuring language",
        "why": "Phishing emails create panic so you act before thinking. Real organisations rarely "
               "demand action within hours.",
        "base": 12, "extra": 3, "cap": 20,
        "patterns": [
            r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"\bact now\b", r"\bright away\b",
            r"\bwithin (24|48|12|72) ?(hours|hrs)\b", r"\bwithin \d+ (hours|days|minutes)\b",
            r"\bfinal (notice|warning|reminder)\b", r"\blast (chance|warning)\b", r"\bexpir(e|es|ed|ing|ation)\b",
            r"\bdeadline\b", r"\bas soon as possible\b", r"\btime[- ]sensitive\b", r"\bdo not (ignore|delay)\b",
            r"\btoday only\b", r"\bbefore it'?s too late\b",
        ],
    },
    "threat": {
        "title": "Threatening consequences",
        "why": "Threats of account closure, legal action or fines are used to scare you into complying.",
        "base": 15, "extra": 3, "cap": 22,
        "patterns": [
            r"\b(account|access|service|card)s? (will|has|have) (be(en)?|get) (closed|suspended|locked|terminated|disabled|blocked|deactivated|restricted)\b",
            r"\b(suspend|terminat|deactivat|restrict|lock)(ed|ion)? (of )?your (account|card|access)\b",
            r"\blegal action\b", r"\barrest(ed)?\b", r"\bpenalt(y|ies)\b", r"\bfine of\b", r"\bpolice\b",
            r"\bunauthori[sz]ed (access|login|activity|transaction|sign[- ]?in)\b",
            r"\bunusual (activity|sign[- ]?in|login)\b", r"\bsuspicious (activity|login)\b",
            r"\bpermanently (deleted|closed|lost)\b",
        ],
    },
    "credentials": {
        "title": "Requests passwords or login details",
        "why": "Legitimate companies NEVER ask you to send or 'confirm' your password, PIN or OTP by email.",
        "base": 22, "extra": 4, "cap": 30,
        "patterns": [
            r"\bpassword\b", r"\bpasscode\b", r"\b(otp|one[- ]time (password|code|pin))\b", r"\bpin( number| code)?\b",
            r"\b(login|log-in|sign[- ]?in) (details|credentials|information)\b", r"\busername\b",
            r"\bverify your (account|identity|email|details|information)\b",
            r"\bconfirm your (account|identity|details|information|password)\b",
            r"\bsecurity (question|code)\b", r"\bre-?enter your\b", r"\bupdate your (account|details|information|password)\b",
        ],
    },
    "financial": {
        "title": "Requests banking or payment information",
        "why": "Requests for card numbers, CVV, bank details or unusual payment methods (gift cards, crypto) "
               "are a hallmark of fraud.",
        "base": 22, "extra": 4, "cap": 30,
        "patterns": [
            r"\bcredit card\b", r"\bdebit card\b", r"\bcard (number|details)\b", r"\bcvv\b", r"\bcvc\b",
            r"\bexpiry date\b", r"\bbank (account|details|information)\b", r"\baccount number\b",
            r"\brouting number\b", r"\bifsc\b", r"\bsort code\b", r"\b(ssn|social security)\b",
            r"\baadhaa?r\b", r"\bpan (card|number)\b", r"\bwire transfer\b", r"\bgift ?cards?\b",
            r"\b(bitcoin|btc|crypto(currency)?|usdt)\b", r"\bprocessing fee\b", r"\bupi pin\b",
            r"\bbilling (information|details)\b", r"\bpayment (details|information) (is|are|was|has)\b",
        ],
    },
    "reward": {
        "title": "Fake offer or reward",
        "why": "Unexpected prizes, refunds or 'free' rewards are bait. If you did not enter a contest, you did not win it.",
        "base": 15, "extra": 3, "cap": 22,
        "patterns": [
            r"\bcongratulations\b", r"\byou('ve| have)? (won|been selected|been chosen)\b", r"\bwinner\b",
            r"\blottery\b", r"\bjackpot\b", r"\bprize\b", r"\bfree (gift|iphone|money|reward|vacation)\b",
            r"\bclaim (your|the|now)\b", r"\breward(s)?\b", r"\bcash ?back\b", r"\brefund\b",
            r"\blucky\b", r"\binheritance\b", r"\b(million|lakh|crore) (dollars|usd|rupees|inr)?\b",
            r"\b100% free\b", r"\bexclusive (offer|deal)\b", r"\bbonus\b",
        ],
    },
    "language": {
        "title": "Typical phishing wording",
        "why": "Generic greetings ('Dear Customer') and pushy call-to-action phrases are common in mass "
               "phishing emails; real companies usually address you by name.",
        "base": 6, "extra": 2, "cap": 12,
        "patterns": [
            r"\bdear (customer|user|client|member|valued|account holder|sir|madam|friend|beneficiary)\b",
            r"\bclick (here|below|the (link|button))\b", r"\bkindly\b", r"\bfollow the link\b",
            r"\bopen the attach(ed|ment)\b", r"\bdownload the attach(ed|ment)\b",
            r"\bfailure to (comply|respond|verify|update)\b", r"\bdo not share this (email|message)\b",
            r"\breply with your\b",
        ],
    },
}

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"'()\[\]{}]+""", re.I)
HREF_RE = re.compile(r"""<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)


def _strip_html(text: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return html.unescape(text)


def parse_headers(text: str) -> dict:
    """Pick common headers (From, Reply-To, Return-Path, Subject) out of pasted text."""
    headers = {}
    for line in text.splitlines()[:40]:
        m = re.match(r"^(From|Reply-To|Return-Path|Subject|To|Sender)\s*:\s*(.+)$", line.strip(), re.I)
        if m:
            headers.setdefault(m.group(1).lower(), m.group(2).strip())
    return headers


def extract_links(text: str):
    """Return (list_of_urls, list_of_(href, visible_text)_pairs_for_html_links)."""
    anchors = [(h.strip(), _strip_html(t).strip()) for h, t in HREF_RE.findall(text)]
    urls = []
    for raw in URL_RE.findall(text) + [h for h, _ in anchors]:
        u = raw.rstrip(".,;:!?")
        if u.lower().startswith("www."):
            u = "http://" + u
        if u.lower().startswith(("http://", "https://")) and u not in urls:
            urls.append(u)
    return urls, anchors


def _analyze_sender(sender: str, body_text: str, headers: dict, inv: Investigation):
    """Check the From address and display name for impersonation."""
    name, addr = parseaddr(sender)
    addr = addr.lower()
    if "@" not in addr:
        inv.check("Sender information", "unavailable",
                  "No valid sender email address provided." if sender else "No sender provided.")
        return None
    domain = addr.split("@", 1)[1]
    issues = 0

    # Brands claimed in the display name, local part or subject
    subject = headers.get("subject", "")
    claimed = brands_mentioned(f"{name} {addr.split('@')[0]} {subject}")
    claimed = [b for b in claimed if not is_official_domain(domain, b)]
    if claimed:
        b = claimed[0]
        issues += 1
        if domain in FREE_EMAIL_PROVIDERS:
            inv.flag(f"Sender claims to be {b} but uses a free email account",
                     f"The message presents itself as {b}, but it was sent from {domain}, a free public "
                     f"email service. {b.capitalize()} would send from its own domain ({BRANDS[b][0]}).",
                     30, evidence=sender)
        else:
            inv.flag(f"Sender domain does not match {b}",
                     f"The sender name/subject refers to {b}, but the address is on '{domain}', which is "
                     f"not an official {b} domain ({', '.join(BRANDS[b][:2])}).", 30, evidence=sender)

    look = lookalike_brand(domain)
    if look:
        issues += 1
        inv.flag(f"Look-alike sender domain ({look[0]})",
                 f"The sender domain '{domain}' imitates '{look[0]}' with a small spelling change.", 35, evidence=addr)

    if any(w in domain for w in ("secure", "verify", "account", "support", "alert", "update", "service")) \
            and not any(is_official_domain(domain, b) for b in BRANDS):
        issues += 1
        inv.flag("Sender domain uses security-themed words",
                 f"'{domain}' contains words like 'secure' or 'support' to appear official.", 8, evidence=domain)

    if re.search(r"\d{4,}", addr.split("@")[0]):
        issues += 1
        inv.flag("Random-looking sender address",
                 "The sender's address contains a long string of digits, typical of throw-away accounts.", 5,
                 evidence=addr)

    # Reply-To pointing somewhere else
    reply_to = parseaddr(headers.get("reply-to", ""))[1].lower()
    if reply_to and "@" in reply_to and registrable_domain(reply_to.split("@")[1]) != registrable_domain(domain):
        issues += 1
        inv.flag("Reply-To address differs from sender",
                 f"Replies would go to '{reply_to}' instead of the sender '{addr}'. Attackers do this so your "
                 "answer reaches them, not the real organisation.", 15, evidence=reply_to)

    inv.check("Sender information", "flagged" if issues else "passed",
              f"{addr}" + (f" ({issues} issue(s))" if issues else " - no impersonation signs found"))
    return domain


def investigate_email(content: str, sender: str = "") -> dict:
    content = (content or "").strip()
    if not content:
        raise ValueError("Please paste the email content.")
    if len(content) > MAX_EMAIL_LENGTH:
        raise ValueError(f"Email is too long (max {MAX_EMAIL_LENGTH:,} characters).")

    headers = parse_headers(content)
    sender = (sender or "").strip() or headers.get("from", "")
    preview = (headers.get("subject") or content.splitlines()[0])[:120]
    inv = Investigation(type="email", target=(f"From: {sender} | " if sender else "") + preview)

    text = _strip_html(content)
    lower = re.sub(r"\s+", " ", text.lower())

    # --- 1. Language categories (basic NLP: phrase matching on normalised text) ---
    for key, cat in CATEGORIES.items():
        hits = []
        for pat in cat["patterns"]:
            for m in re.finditer(pat, lower):
                phrase = m.group(0)
                if phrase not in hits:
                    hits.append(phrase)
        if hits:
            pts = min(cat["cap"], cat["base"] + cat["extra"] * (len(hits) - 1))
            inv.check(cat["title"], "flagged", f"{len(hits)} phrase(s) found")
            inv.flag(cat["title"], cat["why"], pts, evidence=", ".join(f'"{h}"' for h in hits[:8]))
        else:
            inv.check(cat["title"], "passed", "None found.")

    # --- 2. Formatting tricks ---
    words = re.findall(r"[A-Za-z]{3,}", text)
    caps = [w for w in words if w.isupper()]
    if len(words) > 20 and len(caps) / len(words) > 0.15:
        inv.flag("Excessive capital letters",
                 "A large share of words are in CAPITALS - a pressure tactic common in scam emails.", 5,
                 evidence=" ".join(caps[:6]))
    if text.count("!") >= 4:
        inv.flag("Excessive exclamation marks",
                 f"The email contains {text.count('!')} exclamation marks, typical of scam and reward messages.", 4)

    # --- 3. Sender / impersonation ---
    sender_domain = _analyze_sender(sender, text, headers, inv) if sender else None
    if not sender:
        inv.check("Sender information", "skipped", "No sender provided. Add the 'From' address for a deeper check.")

    body_brands = brands_mentioned(text[:5000])
    if body_brands and sender_domain:
        mismatched = [b for b in body_brands if not is_official_domain(sender_domain, b)]
        if mismatched and not any("Sender" in f.title and mismatched[0] in f.title for f in inv.findings):
            b = mismatched[0]
            inv.flag(f"Possible impersonation of {b}",
                     f"The email talks about {b}, but was not sent from an official {b} domain.", 15,
                     evidence=f"sender domain: {sender_domain}")

    # --- 4. Links ---
    urls, anchors = extract_links(content)
    if not urls:
        inv.check("Links in email", "passed", "No links found.")
    else:
        inv.check("Links in email", "passed", f"{len(urls)} link(s) found - each one is analysed below.")

    # Link text that shows one address but points to another
    for href, visible in anchors:
        shown = URL_RE.search(visible or "")
        if shown and href.lower().startswith("http"):
            shown_host = (urlsplit(shown.group(0) if "://" in shown.group(0) else "http://" + shown.group(0)).hostname or "")
            real_host = urlsplit(href).hostname or ""
            if shown_host and real_host and registrable_domain(shown_host) != registrable_domain(real_host):
                inv.flag("Link text hides the real destination",
                         f"The link displays '{shown_host}' but actually opens '{real_host}'. This is a classic "
                         "phishing trick.", 30, evidence=f"{visible[:60]} -> {href[:80]}")

    brand_mentioned_in_email = bool(body_brands)
    for i, url in enumerate(urls[:10], 1):
        sub = Investigation(type="url", target=url)
        analyze_url_static(url, sub)
        host = urlsplit(url).hostname or ""
        sub_score = min(100, sum(f.points for f in sub.findings))
        if sub_score >= 15:
            pts = min(35, max(8, round(sub_score * 0.45)))
            reasons = "; ".join(f.title for f in sorted(sub.findings, key=lambda f: -f.points)[:4])
            inv.check(f"Link {i}: {host}", "flagged", reasons)
            inv.flag(f"Suspicious link: {host}",
                     f"This link has its own warning signs ({reasons}). Do not click it.", pts, evidence=url[:150])
        elif sub_score > 0:
            inv.check(f"Link {i}: {host}", "passed", "Minor issues only: " + "; ".join(f.title for f in sub.findings))
        else:
            inv.check(f"Link {i}: {host}", "passed", "No URL-level warning signs.")
        if i <= 5:
            add_threat_intel(url, inv, label=f"Link {i} ")

    if len(urls) > 10:
        inv.note(f"Only the first 10 of {len(urls)} links were analysed.")
    if urls and brand_mentioned_in_email:
        inv.note("Tip: hover over links (without clicking) to see where they really go.")
    if urls and not threat_intel.any_configured():
        inv.note("Threat intelligence APIs are not configured, so links were checked with rules only.")
    inv.note("Email content was analysed as text. No links were opened and no attachments were processed.")
    return inv.build_report()
