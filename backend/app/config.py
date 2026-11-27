"""
Application settings.

All values are read from environment variables (or a local `.env` file).
API keys are OPTIONAL - PhishTrace works without them, and the related
checks are simply labelled as "unavailable" in reports.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

# Folder that contains this backend (…/backend)
BASE_DIR = Path(__file__).resolve().parent.parent

# Load backend/.env if it exists (it is git-ignored, so keys never get committed)
load_dotenv(BASE_DIR / ".env")

# --- Optional threat intelligence keys -------------------------------------
GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

# --- Feature switches -------------------------------------------------------
# WHOIS lookups use the internet (port 43). Set ENABLE_WHOIS=false to skip them.
ENABLE_WHOIS = os.getenv("ENABLE_WHOIS", "true").lower() == "true"

# --- Database ---------------------------------------------------------------
DATABASE_PATH = Path(os.getenv("DATABASE_PATH", BASE_DIR / "phishtrace.db"))

# --- Safe fetching limits (website investigation) ----------------------------
FETCH_TIMEOUT_SECONDS = 8          # give up on slow servers
FETCH_MAX_BYTES = 1_000_000        # read at most 1 MB of HTML
FETCH_MAX_REDIRECTS = 5            # follow at most 5 redirects (each one re-validated)
EXTERNAL_API_TIMEOUT_SECONDS = 8   # timeout for Safe Browsing / VirusTotal / WHOIS

# --- Input limits ------------------------------------------------------------
MAX_URL_LENGTH = 2048
MAX_EMAIL_LENGTH = 50_000

# Frontend origins allowed to call the API during development
CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
