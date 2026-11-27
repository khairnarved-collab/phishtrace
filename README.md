# 🛡️ PhishTrace – Intelligent Phishing Investigation Platform

> **Investigate Before You Trust.** Detect phishing threats, suspicious websites and malicious emails.

🌐 **Live demo:** <https://phishtrace-fj8p.onrender.com>
*(Free hosting: if the site has been idle, the first load takes about 30–50 seconds while it wakes up.)*

PhishTrace investigates suspicious **URLs**, **websites** and **emails** and produces a clear, explainable
security report. It doesn't just say "safe" or "dangerous": it lists every warning sign it found, explains
why each one matters, and recommends what to do.

![Dashboard](docs/screenshots/dashboard.png)

---

## ✨ Features

| | |
|---|---|
| 🔗 **URL Investigation** | HTTPS, IP-address hosts, `@` tricks, punycode/Unicode look-alikes, misleading words, brand impersonation, typo-squatting (`paypa1.com`), abused TLDs, link shorteners, long/suspicious parameters, open-redirect parameters, domain age (WHOIS), threat intelligence |
| ✉️ **Email Investigation** | Urgent and threatening language, password/OTP requests, banking/payment requests, fake rewards, generic greetings, sender impersonation, free-mail senders posing as brands, Reply-To mismatch, link text that hides the real destination, analysis of every link |
| 🌐 **Website Investigation** | Reads **only the HTML** (no JavaScript is run, nothing is submitted): login/password forms, card and ID data collection, misleading titles, server and script redirects, forms posting to other domains, hidden iframes, obfuscated JS, copied brand resources, invalid TLS certificates |
| 📊 **Risk assessment** | Transparent rule-based score 0–100 → Low / Medium / High / Critical. **Confirmed threat-intel matches are clearly separated from rule-based indicators.** |
| 📄 **Reports** | Detailed on-screen report plus **PDF download** |
| 🗂️ **History & dashboard** | Every investigation is stored in SQLite, with filters, statistics and delete |
| 🔒 **Secure by design** | SSRF protection, URL validation, timeouts, size limits, keys kept server-side only |

### Risk levels

| Score | Level | Meaning |
|------:|-------|---------|
| 0–24 | 🟢 Low | No strong warning signs. This is **not** a guarantee of safety. |
| 25–49 | 🟡 Medium | Some warning signs. Verify through an official channel. |
| 50–74 | 🟠 High | Several strong indicators. Avoid. |
| 75–100 | 🔴 Critical | Very likely phishing, or a confirmed threat-intelligence match. |

Each indicator adds a fixed, documented number of points (shown in the report). A confirmed match in Google
Safe Browsing or VirusTotal always raises the score to at least 90. Scores are **never random**, and checks
that could not run are labelled **"Unavailable"** rather than counted as safe.

---

## 🧰 Technology Stack

| Layer | Technology |
|-------|------------|
| Frontend | React 18, Vite, Tailwind CSS 4, React Router, lucide-react icons |
| Backend | Python 3.10+, FastAPI, Uvicorn |
| Database | SQLite (built into Python, no installation needed) |
| Analysis | Regular expressions, URL parsing, phrase-pattern NLP, rule-based detection, HTML parsing |
| PDF | ReportLab |
| Optional integrations | Google Safe Browsing API, VirusTotal API, WHOIS (python-whois) |

---

## 🚀 Installation (Windows, step by step)

### 1. Install the two prerequisites (one time only)

1. **Python 3.10 or newer**: download it from <https://www.python.org/downloads/>.
   ⚠️ On the first installer screen, tick **"Add python.exe to PATH"**.
2. **Node.js LTS (version 18 or newer)**: download it from <https://nodejs.org/> and install it with the default options.

To check both are installed, open a **new** Command Prompt and run:

```bat
python --version
node --version
```

### 2. Get the project

Unzip the project (or `git clone` it) into a folder such as `C:\Projects\phishtrace`.

### 3. Easiest way: double-click the scripts

1. Double-click **`setup.bat`**. It installs everything. This takes 1–3 minutes and only needs to be done once.
2. Double-click **`start.bat`**. Two black windows open (backend and frontend), and your browser opens
   **http://localhost:5173** automatically.

To stop PhishTrace, close the two black windows.

### 4. Manual way (useful to understand what the scripts do)

Open **two** Command Prompt windows.

**Window 1: backend (API on port 8000)**

```bat
cd C:\Projects\phishtrace\backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python -m uvicorn app.main:app --reload --port 8000
```

**Window 2: frontend (website on port 5173)**

```bat
cd C:\Projects\phishtrace\frontend
npm install
npm run dev
```

Then open **http://localhost:5173** in your browser.

> The next time, you only need `.venv\Scripts\activate` + the `uvicorn` line in window 1, and `npm run dev` in window 2.

<details>
<summary>macOS / Linux</summary>

```bash
cd backend && python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt && cp .env.example .env
python -m uvicorn app.main:app --reload --port 8000
# in a second terminal
cd frontend && npm install && npm run dev
```
</details>

### Troubleshooting

| Problem | Fix |
|---------|-----|
| `'python' is not recognized` | Reinstall Python and tick **Add to PATH**, then open a *new* Command Prompt. |
| The website shows *"Cannot reach the PhishTrace backend"* | The backend window must be running. Check it for errors. |
| `running scripts is disabled` (PowerShell) | Use **Command Prompt** (`cmd`) instead of PowerShell, or run `.venv\Scripts\activate.bat`. |
| Port 8000 or 5173 already in use | Close the other program, or restart your computer. |
| Domain age always shows *Unavailable* | Some networks block WHOIS (port 43). This is expected; the check is simply labelled unavailable. |

---

## 🌍 Deploy Online (free, on Render)

GitHub Pages only hosts static files and cannot run the Python backend. PhishTrace includes a
`Dockerfile` and `render.yaml`, so [Render](https://render.com) can host the website and the backend together for free.

1. Sign up at <https://render.com> with **"Sign in with GitHub"**.
2. Open <https://dashboard.render.com/blueprints>, click **New Blueprint Instance**, and choose this repository.
3. Click **Apply**. The first build takes about 5 minutes. Your link will be `https://phishtrace-xxxx.onrender.com`.
4. Optional: add API keys under **Environment** in the Render dashboard (never in the code).

Notes on the free plan: the site sleeps after 15 minutes of inactivity, so the next visit takes about 30–50 seconds to wake it.
Investigation history is not kept after a restart or redeploy.

---

## 🔑 Optional API Configuration

PhishTrace works **without any API keys**. Keys add confirmed threat-intelligence checks. Both are **free**.

1. In the `backend` folder, open the file **`.env`** (created by setup from `.env.example`) in Notepad.
2. Paste your key(s) after the `=` sign:

```ini
GOOGLE_SAFE_BROWSING_API_KEY=your-key-here
VIRUSTOTAL_API_KEY=your-key-here
ENABLE_WHOIS=true
```

3. Restart the backend. The dashboard's **Integrations** bar shows what is enabled.

**Google Safe Browsing key:**
1. Go to <https://console.cloud.google.com/>, then create a project.
2. Open **APIs & Services → Library**, search for **Safe Browsing API** and click **Enable**.
3. Open **APIs & Services → Credentials → Create credentials → API key**, then copy it.

**VirusTotal key:**
1. Create a free account at <https://www.virustotal.com/gui/join-us>.
2. Click your profile icon, choose **API Key**, then copy it. (The free tier allows 4 requests per minute.)

🔒 Keys stay in the backend. They are never sent to the browser, and `.env` is in `.gitignore` so it is never
committed to GitHub.

---

## 🧪 Sample Test Cases

Every investigation page has **"Try a sample"** buttons. More cases are in [`samples/test_urls.md`](samples/test_urls.md):

| Input | Expected |
|-------|----------|
| `https://www.google.com` | 🟢 Low |
| `http://paypal-secure-login.verify-account.xyz/webscr?cmd=login` | 🔴 Critical: brand impersonation, misleading words, no HTTPS, .xyz |
| `https://paypa1.com/signin` | 🟡 Medium: look-alike domain |
| `https://www.apple.com@secure-update.top/verify` | 🔴 `@` trick |
| `samples/phishing_email_paypal.txt` | 🔴 Critical: 9 indicators |
| `samples/legitimate_email.txt` | 🟢 Low |
| Website: `http://169.254.169.254/latest/meta-data/` | Blocked by SSRF protection; investigation marked *limited* |

### Automated tests

```bat
cd backend
.venv\Scripts\activate
python -m pytest -v
```

There are 29 tests covering URL rules, email rules, website HTML analysis, SSRF blocking, scoring and the API (including PDF generation).

---

## 🔒 Security Design

| Requirement | How PhishTrace handles it |
|-------------|---------------------------|
| Never execute suspicious URLs | URL and email investigations treat links as **text only**. Website investigation downloads HTML and parses it with Python's `html.parser`, so **no JavaScript runs**. |
| No downloads | If a site returns a file (non-HTML Content-Type), the body is **not read**. |
| No form submission | Only `GET` requests are made. Forms are inspected, never submitted. |
| **SSRF protection** | Only `http/https`, ports 80/443/8080/8443, no credentials in URLs. The hostname is resolved and **every IP must be public** (blocks localhost, 10.x, 192.168.x, 169.254.169.254 cloud metadata, IPv6 local, etc.). The connection is **pinned to the validated IP** (prevents DNS rebinding). Redirects are followed manually (max 5), and **each hop is re-validated**. |
| Timeouts and size limits | 8-second timeouts and a 1 MB maximum page size. Input limits: 2,048-character URLs and 50,000-character emails. |
| Input validation | Pydantic models with length limits. Invalid input returns a clear HTTP 400 message. |
| API keys | Read from `backend/.env` on the server only. The `/api/status` endpoint returns only true/false. |
| Honest results | Unavailable checks are labelled. A low score always says *"this does not prove it is safe"*. |

---

## 📁 Project Structure

```
phishtrace/
├── setup.bat                 # one-time install (Windows)
├── Dockerfile / render.yaml  # free online hosting on Render
├── start.bat                 # start backend + frontend (Windows)
├── README.md
├── .gitignore
├── samples/                  # sample emails and URLs for demos
├── docs/screenshots/         # images used in this README
│
├── backend/                  # Python + FastAPI
│   ├── requirements.txt
│   ├── .env.example          # copy to .env and add optional keys
│   ├── app/
│   │   ├── main.py           # API routes
│   │   ├── config.py         # settings and limits
│   │   ├── database.py       # SQLite history
│   │   ├── scoring.py        # risk score, levels, recommendations
│   │   ├── safe_fetch.py     # SSRF-safe URL validation and fetching
│   │   ├── threat_intel.py   # Google Safe Browsing and VirusTotal (optional)
│   │   ├── whois_lookup.py   # domain age
│   │   ├── pdf_report.py     # PDF generation
│   │   └── analyzers/
│   │       ├── brands.py           # brand list, look-alike detection
│   │       ├── url_analyzer.py
│   │       ├── email_analyzer.py
│   │       └── website_analyzer.py
│   └── tests/                # pytest tests and HTML fixture
│
└── frontend/                 # React + Tailwind
    ├── package.json
    ├── vite.config.js        # forwards /api to the backend
    └── src/
        ├── App.jsx           # page routes
        ├── api.js            # all backend calls
        ├── samples.js        # "Try a sample" data
        ├── components/       # Header, table, badges, gauge
        └── pages/            # Home, Investigate, Report, History
```

### API endpoints

Interactive documentation is available at **http://127.0.0.1:8000/docs** while the backend is running.

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | `/api/investigate/url` | `{"url": "..."}` |
| POST | `/api/investigate/email` | `{"content": "...", "sender": "optional"}` |
| POST | `/api/investigate/website` | `{"url": "..."}` |
| GET | `/api/investigations` | History (`?type=&level=&limit=&offset=`) |
| GET | `/api/investigations/{id}` | Full report |
| GET | `/api/investigations/{id}/pdf` | PDF report |
| DELETE | `/api/investigations/{id}` | Delete from history |
| GET | `/api/stats` | Dashboard numbers |
| GET | `/api/status` | Which integrations are enabled |

---

## 📸 Screenshots

| Dashboard | URL report |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![URL report](docs/screenshots/url-report.png) |

| Email investigation | Email report |
|---|---|
| ![Email form](docs/screenshots/email-form.png) | ![Email report](docs/screenshots/email-report.png) |

| Website (SSRF blocked) | History |
|---|---|
| ![Website report](docs/screenshots/website-report.png) | ![History](docs/screenshots/history.png) |

---

## 🔮 Future Improvements

- Parse full `.eml` files, including SPF/DKIM/DMARC authentication results
- Screenshot websites inside an isolated sandbox (headless browser in a container)
- Add more free intelligence feeds (PhishTank, OpenPhish, URLhaus)
- Visual brand impersonation detection (logo / favicon similarity)
- Machine-learning classifier trained on public phishing datasets, alongside the transparent rules
- User accounts and team sharing of reports
- Browser extension that sends the current link to PhishTrace
- Docker Compose for one-command deployment

---

## ⚠️ Disclaimer

PhishTrace is an educational investigation tool. Rule-based indicators are warning signs, not proof.
No tool can guarantee that a URL, website or email is safe. Always verify through official channels.
