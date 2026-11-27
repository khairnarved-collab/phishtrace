"""
Domain age lookup using WHOIS (free, no API key needed).

Newly registered domains are a common phishing sign: attackers register a
domain, use it for a few days, then abandon it.

WHOIS servers are often slow or rate-limited, so the lookup runs in a
background thread with a hard timeout. If it fails, the check is labelled
"unavailable" - never guessed.
"""
import concurrent.futures
from datetime import datetime, timezone

from . import config

_executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)


def _query(domain: str):
    import whois  # python-whois package
    data = whois.whois(domain)
    created = data.creation_date
    if isinstance(created, list):
        created = min(d for d in created if isinstance(d, datetime)) if created else None
    return created, data.registrar


def domain_age_days(domain: str) -> dict:
    """Returns {"status": "ok"|"unavailable", "age_days": int|None, "created": str, "registrar": str, "detail": str}"""
    if not config.ENABLE_WHOIS:
        return {"status": "unavailable", "age_days": None, "detail": "WHOIS lookups are disabled (ENABLE_WHOIS=false)."}
    try:
        future = _executor.submit(_query, domain)
        created, registrar = future.result(timeout=config.EXTERNAL_API_TIMEOUT_SECONDS)
    except concurrent.futures.TimeoutError:
        return {"status": "unavailable", "age_days": None, "detail": "WHOIS server did not respond in time."}
    except Exception as exc:
        return {"status": "unavailable", "age_days": None,
                "detail": f"WHOIS data not available for this domain ({exc.__class__.__name__})."}

    if not isinstance(created, datetime):
        return {"status": "unavailable", "age_days": None,
                "detail": "The WHOIS record does not include a registration date."}
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - created).days
    return {
        "status": "ok",
        "age_days": age,
        "created": created.date().isoformat(),
        "registrar": str(registrar or "unknown"),
        "detail": f"Registered on {created.date().isoformat()} ({age} days ago).",
    }
