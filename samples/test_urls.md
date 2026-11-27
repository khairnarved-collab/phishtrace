# Sample test cases

Paste these into PhishTrace to see how the different checks behave.
These are **made-up example addresses** for demonstration - most of them do not exist.
Do not visit them in a normal browser.

## URL Investigation

| URL | What it demonstrates | Expected level |
|-----|----------------------|----------------|
| `https://www.google.com` | Official domain, HTTPS, no tricks | Low |
| `http://paypal-secure-login.verify-account.xyz/webscr?cmd=login` | Brand name on a fake domain, misleading words, no HTTPS, abused TLD | Critical |
| `http://192.168.1.5/login.php` | IP address instead of domain, no HTTPS | Medium |
| `https://paypa1.com/signin` | Look-alike (typo-squatted) domain | Medium |
| `https://www.apple.com@secure-update.top/verify` | `@` trick - the real host is after the `@` | Critical |
| `http://xn--pypal-4ve.com/` | Punycode domain (can show Unicode look-alike letters) | Medium |
| `https://bit.ly/3xYz123` | Link shortener hides destination | Low |
| `https://example.com/redirect?url=https://evil.example/login&token=abc` | Embedded redirect parameter | Low/Medium |

## Website Investigation

| URL | What it demonstrates |
|-----|----------------------|
| `https://example.com` | A real, simple page: few indicators |
| `https://github.com/login` | A legitimate login page on its official domain |
| `http://127.0.0.1:8000` | **Blocked** by SSRF protection (private address) |
| `http://169.254.169.254/latest/meta-data/` | **Blocked** (cloud metadata address) |
| `https://this-domain-does-not-exist-12345.com` | Limited investigation - site cannot be reached |

## Email Investigation

Open the `.txt` files in this folder and paste their content into the Email page, or use the
**"Load sample"** buttons on the Email Investigation page.

- `phishing_email_paypal.txt` - urgency, threats, password/card request, fake sender, Reply-To mismatch, malicious-looking link.
- `phishing_email_lottery.txt` - fake prize, gift-card/Bitcoin payment, look-alike sender domain, link shortener.
- `legitimate_email.txt` - a normal email that should score Low.
