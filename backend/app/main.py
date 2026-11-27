"""
PhishTrace API (FastAPI).

Run with:   uvicorn app.main:app --reload
Docs:       http://127.0.0.1:8000/docs   (interactive API explorer)
"""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from . import config, database, threat_intel
from .analyzers.email_analyzer import investigate_email
from .analyzers.url_analyzer import investigate_url
from .analyzers.website_analyzer import investigate_website
from .pdf_report import build_pdf
from .safe_fetch import UnsafeURLError

@asynccontextmanager
async def lifespan(_app):
    database.init_db()          # create the SQLite table on first run
    yield


app = FastAPI(title="PhishTrace API", version="1.0.0",
              description="Intelligent phishing investigation platform", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
)


# ---------- Request models (input validation) ----------
class UrlRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=config.MAX_URL_LENGTH)


class EmailRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=config.MAX_EMAIL_LENGTH)
    sender: str = Field("", max_length=320)


async def _run_and_save(func, *args):
    """Run an analyzer in a worker thread (they do network I/O) and store the result."""
    try:
        report = await run_in_threadpool(func, *args)
    except (UnsafeURLError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:  # unexpected bug - do not leak internals
        print("Investigation error:", repr(exc))
        raise HTTPException(status_code=500, detail="The investigation failed unexpectedly. Please try again.")
    report["id"] = database.save_investigation(report)
    return report


# ---------- Investigation endpoints ----------
@app.post("/api/investigate/url")
async def api_investigate_url(req: UrlRequest):
    return await _run_and_save(investigate_url, req.url)


@app.post("/api/investigate/email")
async def api_investigate_email(req: EmailRequest):
    return await _run_and_save(investigate_email, req.content, req.sender)


@app.post("/api/investigate/website")
async def api_investigate_website(req: UrlRequest):
    return await _run_and_save(investigate_website, req.url)


# ---------- History & dashboard ----------
@app.get("/api/investigations")
def api_list(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
             type: str = Query("", pattern="^(|url|email|website)$"),
             level: str = Query("", pattern="^(|Low|Medium|High|Critical)$")):
    return database.list_investigations(limit, offset, type, level)


@app.get("/api/investigations/{inv_id}")
def api_get(inv_id: int):
    report = database.get_investigation(inv_id)
    if not report:
        raise HTTPException(404, "Investigation not found.")
    return report


@app.delete("/api/investigations/{inv_id}")
def api_delete(inv_id: int):
    if not database.delete_investigation(inv_id):
        raise HTTPException(404, "Investigation not found.")
    return {"deleted": inv_id}


@app.get("/api/investigations/{inv_id}/pdf")
def api_pdf(inv_id: int):
    report = database.get_investigation(inv_id)
    if not report:
        raise HTTPException(404, "Investigation not found.")
    pdf = build_pdf(report)
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="phishtrace-report-{inv_id}.pdf"'})


@app.get("/api/stats")
def api_stats():
    return database.get_stats()


@app.get("/api/status")
def api_status():
    """Tells the frontend which optional integrations are active (never returns the keys)."""
    return {
        "status": "ok",
        "integrations": {
            "google_safe_browsing": bool(config.GOOGLE_SAFE_BROWSING_API_KEY),
            "virustotal": bool(config.VIRUSTOTAL_API_KEY),
            "whois": config.ENABLE_WHOIS,
        },
        "threat_intel_configured": threat_intel.any_configured(),
    }


# ---------- Serve the built React website (used for online deployment) ----------
# After `npm run build`, the website lives in frontend/dist. If that folder exists,
# the backend serves it too, so a single server runs the whole app.
# During local development (npm run dev) this folder usually does not exist and
# Vite serves the website instead.
FRONTEND_DIST = (config.BASE_DIR.parent / "frontend" / "dist").resolve()

if FRONTEND_DIST.is_dir():
    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_frontend(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(404, "Not found.")
        candidate = (FRONTEND_DIST / full_path).resolve()
        # only serve real files that are inside the dist folder (no path traversal)
        if full_path and candidate.is_file() and FRONTEND_DIST in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST / "index.html")   # React Router handles the page
