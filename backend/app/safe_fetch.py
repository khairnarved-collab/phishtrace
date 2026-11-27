"""
Safe URL validation and fetching.

This module protects the server from Server-Side Request Forgery (SSRF):
an attacker could otherwise ask PhishTrace to "investigate" an internal
address such as http://127.0.0.1:8000/admin or a cloud metadata service
(http://169.254.169.254/) and read private data.

Protections:
1. Only http/https URLs, only standard web ports, no usernames/passwords in the URL.
2. The hostname is resolved to IP addresses and EVERY address must be a public
   internet address (no localhost, private LAN, link-local, multicast, ...).
3. We connect to the exact IP we validated (IP pinning) so a DNS trick cannot
   swap in a private address between validation and connection.
4. Redirects are NOT followed automatically - each hop is validated again.
5. Strict timeouts and a maximum download size. Only HTML/text is read.
6. Nothing is executed: no JavaScript, no forms submitted, no files saved.
"""
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urljoin

import certifi
import urllib3

from . import config

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443}
USER_AGENT = "PhishTrace-Investigator/1.0 (+safe read-only security scan)"


class UnsafeURLError(ValueError):
    """Raised when a URL must not be fetched (invalid or points to a private network)."""


def normalize_url(raw: str) -> str:
    """Trim the input and add http:// when the user typed only a domain."""
    url = (raw or "").strip()
    if not url:
        raise UnsafeURLError("Please enter a URL.")
    if len(url) > config.MAX_URL_LENGTH:
        raise UnsafeURLError(f"URL is too long (max {config.MAX_URL_LENGTH} characters).")
    if any(ch.isspace() for ch in url):
        raise UnsafeURLError("URL must not contain spaces.")
    # Something like "javascript:..." or "data:..." has a scheme but no "//"
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(?!\d)", url)
    if scheme_match and "://" not in url and scheme_match.group(1).lower() not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http:// and https:// URLs can be investigated.")
    if "://" not in url:
        url = "http://" + url
    parts = urlsplit(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http:// and https:// URLs can be investigated.")
    if not parts.hostname:
        raise UnsafeURLError("The URL does not contain a valid host name.")
    return url


def is_public_ip(ip_text: str) -> bool:
    ip = ipaddress.ip_address(ip_text)
    # IPv4-mapped IPv6 (::ffff:127.0.0.1) - check the embedded IPv4 address
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def resolve_public_ips(hostname: str) -> list:
    """Resolve a hostname and make sure every address is public. Returns the IPs."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise UnsafeURLError(f"The domain '{hostname}' could not be resolved (it may not exist or you are offline).")
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise UnsafeURLError(f"No IP address found for '{hostname}'.")
    for ip in ips:
        if not is_public_ip(ip):
            raise UnsafeURLError(
                "Blocked for safety: this address points to a private, local or reserved "
                "network. PhishTrace only contacts public internet addresses."
            )
    return ips


def validate_fetch_target(url: str):
    """Check a URL is safe to contact. Returns (parts, pinned_ip)."""
    parts = urlsplit(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http and https URLs can be fetched.")
    if parts.username or parts.password:
        raise UnsafeURLError("URLs containing usernames or passwords are not fetched.")
    try:
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        raise UnsafeURLError("The URL has an invalid port number.")
    if port not in ALLOWED_PORTS:
        raise UnsafeURLError(f"Port {port} is not allowed. Only standard web ports are fetched.")
    ips = resolve_public_ips(parts.hostname)
    return parts, port, ips[0]


@dataclass
class FetchResult:
    final_url: str
    status: int = 0
    html: str = ""
    content_type: str = ""
    redirects: list = field(default_factory=list)   # list of (from_url, to_url, status)
    truncated: bool = False
    tls_error: str = ""


def _request_once(url: str, verify_tls: bool = True):
    """Make ONE GET request to a validated, pinned IP. Does not follow redirects."""
    parts, port, ip = validate_fetch_target(url)
    host = parts.hostname
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    timeout = urllib3.Timeout(connect=config.FETCH_TIMEOUT_SECONDS, read=config.FETCH_TIMEOUT_SECONDS)
    headers = {
        "Host": host if port in (80, 443) else f"{host}:{port}",
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
        "Accept-Encoding": "identity",   # no compression -> size limit is exact
    }
    if parts.scheme.lower() == "https":
        pool = urllib3.HTTPSConnectionPool(
            ip, port=port, timeout=timeout, retries=False,
            server_hostname=host,                       # correct SNI for the real host
            assert_hostname=host if verify_tls else False,
            cert_reqs=ssl.CERT_REQUIRED if verify_tls else ssl.CERT_NONE,
            ca_certs=certifi.where() if verify_tls else None,
        )
    else:
        pool = urllib3.HTTPConnectionPool(ip, port=port, timeout=timeout, retries=False)

    resp = pool.urlopen("GET", path, headers=headers, redirect=False,
                        preload_content=False, assert_same_host=False)
    return resp


def safe_fetch(url: str) -> FetchResult:
    """
    Fetch a page's HTML safely, following up to FETCH_MAX_REDIRECTS redirects
    (each redirect target is validated again before it is contacted).
    """
    current = url
    result = FetchResult(final_url=url)
    verify_tls = True

    for _ in range(config.FETCH_MAX_REDIRECTS + 1):
        try:
            resp = _request_once(current, verify_tls=verify_tls)
        except urllib3.exceptions.SSLError as exc:
            if not verify_tls:
                raise
            # Record the certificate problem, then read the page without verification.
            # We still only READ html - nothing is submitted or executed.
            result.tls_error = str(exc.__class__.__name__)
            verify_tls = False
            resp = _request_once(current, verify_tls=False)
        except urllib3.exceptions.MaxRetryError as exc:
            reason = exc.reason
            if isinstance(reason, urllib3.exceptions.SSLError) and verify_tls:
                result.tls_error = "SSLError"
                verify_tls = False
                resp = _request_once(current, verify_tls=False)
            else:
                raise ConnectionError(f"Could not connect to the website ({reason.__class__.__name__}).")
        except (urllib3.exceptions.TimeoutError, urllib3.exceptions.NewConnectionError) as exc:
            raise ConnectionError(f"Could not connect to the website ({exc.__class__.__name__}).")

        try:
            status = resp.status
            if status in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                nxt = urljoin(current, resp.headers["Location"])
                result.redirects.append((current, nxt, status))
                current = nxt
                continue

            result.final_url = current
            result.status = status
            result.content_type = resp.headers.get("Content-Type", "")
            ctype = result.content_type.lower()
            if ctype and not any(t in ctype for t in ("text/html", "application/xhtml", "text/plain")):
                # Not a web page (e.g. a file download). We do NOT download it.
                result.html = ""
                return result

            body = resp.read(config.FETCH_MAX_BYTES + 1, decode_content=False)
            if len(body) > config.FETCH_MAX_BYTES:
                body = body[: config.FETCH_MAX_BYTES]
                result.truncated = True
            charset = "utf-8"
            if "charset=" in ctype:
                charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
            try:
                result.html = body.decode(charset, errors="replace")
            except LookupError:
                result.html = body.decode("utf-8", errors="replace")
            return result
        finally:
            resp.release_conn()

    raise ConnectionError(f"Too many redirects (more than {config.FETCH_MAX_REDIRECTS}).")
