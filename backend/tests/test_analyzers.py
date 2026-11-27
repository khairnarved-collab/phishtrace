"""
Automated tests. Run from the backend folder with:   python -m pytest -v

Network lookups (WHOIS / threat intel) are switched off here so tests are fast
and give the same result on every computer.
"""
from pathlib import Path

import pytest

from app import config

config.ENABLE_WHOIS = False
config.GOOGLE_SAFE_BROWSING_API_KEY = ""
config.VIRUSTOTAL_API_KEY = ""

from app.analyzers.email_analyzer import investigate_email           # noqa: E402
from app.analyzers.url_analyzer import investigate_url               # noqa: E402
from app.analyzers.website_analyzer import analyze_html, investigate_website  # noqa: E402
from app.safe_fetch import UnsafeURLError, normalize_url, validate_fetch_target  # noqa: E402
from app.scoring import Investigation, risk_level                    # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "samples"
FIXTURES = Path(__file__).parent / "fixtures"


def titles(report):
    return " | ".join(f["title"] for f in report["findings"])


# ---------------- URL ----------------
def test_official_domain_is_low():
    r = investigate_url("https://www.google.com")
    assert r["risk_level"] == "Low"
    assert r["findings"] == []
    # Must never claim "safe" - summary warns it is not proof
    assert "NOT prove" in r["summary"]


def test_brand_impersonation_is_critical():
    r = investigate_url("http://paypal-secure-login.verify-account.xyz/webscr?cmd=login")
    assert r["risk_level"] in ("High", "Critical")
    assert "brand impersonation" in titles(r).lower()
    assert "No HTTPS" in titles(r)


def test_ip_address_url():
    r = investigate_url("http://192.168.1.5/login.php")
    assert "IP address" in titles(r)


def test_at_symbol_trick():
    r = investigate_url("https://www.apple.com@secure-update.top/verify")
    assert "'@' symbol" in titles(r)


def test_lookalike_domain():
    r = investigate_url("https://paypa1.com/signin")
    assert "Look-alike" in titles(r)


def test_unavailable_checks_are_labelled():
    r = investigate_url("https://example.com")
    statuses = {c["name"]: c["status"] for c in r["checks"]}
    assert statuses["Threat intel: Google Safe Browsing"] == "unavailable"
    assert statuses["Domain age (WHOIS)"] == "unavailable"
    assert r["confirmed_threat"] is False


def test_invalid_url_rejected():
    with pytest.raises(UnsafeURLError):
        normalize_url("javascript:alert(1)")
    with pytest.raises(UnsafeURLError):
        normalize_url("   ")


# ---------------- SSRF protection ----------------
@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://localhost:8000/", "http://10.0.0.5/", "http://192.168.0.1/",
    "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://0.0.0.0/",
    "http://user:pass@example.com/", "http://example.com:22/",
])
def test_ssrf_targets_blocked(url):
    with pytest.raises(UnsafeURLError):
        validate_fetch_target(url)


def test_website_blocked_target_is_reported_as_limited():
    r = investigate_website("http://127.0.0.1:8000/admin")
    page = [c for c in r["checks"] if c["name"] == "Page content"][0]
    assert page["status"] == "unavailable"
    assert any("limited" in n.lower() for n in r["notes"])


# ---------------- Email ----------------
def test_paypal_phishing_email():
    r = investigate_email((SAMPLES / "phishing_email_paypal.txt").read_text())
    t = titles(r)
    assert r["risk_level"] == "Critical"
    for expected in ("Urgent", "Threatening", "passwords", "banking", "free email", "Reply-To", "Suspicious link"):
        assert expected in t, expected


def test_lottery_email():
    r = investigate_email((SAMPLES / "phishing_email_lottery.txt").read_text())
    t = titles(r)
    assert r["risk_level"] in ("High", "Critical")
    assert "reward" in t.lower()
    assert "Look-alike sender" in t


def test_legitimate_email_is_low():
    r = investigate_email((SAMPLES / "legitimate_email.txt").read_text())
    assert r["risk_level"] == "Low", titles(r)


def test_hidden_link_destination():
    html = 'Dear customer, <a href="http://evil.example/login">https://www.paypal.com</a>'
    r = investigate_email(html)
    assert "Link text hides the real destination" in titles(r)


def test_empty_email_rejected():
    with pytest.raises(ValueError):
        investigate_email("   ")


# ---------------- Website HTML ----------------
def test_fake_login_page_html():
    inv = Investigation(type="website", target="https://paypal-check.example/login")
    analyze_html((FIXTURES / "fake_login_page.html").read_text(), "https://paypal-check.example/login", inv)
    r = inv.build_report()
    t = titles(r)
    assert "Misleading title" in t
    assert "Login form imitating paypal" in t
    assert "Form submits to a different domain" in t
    assert "card or banking" in t
    assert r["risk_level"] == "Critical"


def test_official_login_page_not_flagged_as_impersonation():
    html = "<title>Sign in - Google Accounts</title><form action='/signin'><input type=password name=p></form>"
    inv = Investigation(type="website", target="https://accounts.google.com/")
    analyze_html(html, "https://accounts.google.com/", inv)
    assert inv.build_report()["risk_level"] == "Low"


# ---------------- Scoring ----------------
def test_risk_levels():
    assert risk_level(0) == "Low"
    assert risk_level(30) == "Medium"
    assert risk_level(60) == "High"
    assert risk_level(80) == "Critical"


def test_confirmed_threat_forces_high_score():
    inv = Investigation(type="url", target="x")
    inv.flag("CONFIRMED", "listed", 60, kind="threat_intel")
    r = inv.build_report()
    assert r["risk_score"] >= 90 and r["confirmed_threat"]
