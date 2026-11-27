"""API tests using FastAPI's TestClient (uses a temporary database)."""
import pytest
from fastapi.testclient import TestClient

from app import config

config.ENABLE_WHOIS = False
config.GOOGLE_SAFE_BROWSING_API_KEY = ""
config.VIRUSTOTAL_API_KEY = ""


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATABASE_PATH", tmp_path / "test.db")
    from app.main import app
    with TestClient(app) as c:
        yield c


def test_full_flow(client):
    r = client.post("/api/investigate/url", json={"url": "http://paypal-login.verify-account.xyz"})
    assert r.status_code == 200
    rep = r.json()
    assert rep["id"] and 0 <= rep["risk_score"] <= 100

    client.post("/api/investigate/email", json={"content": "Hi, see you at lunch tomorrow!", "sender": ""})

    stats = client.get("/api/stats").json()
    assert stats["total"] == 2 and stats["low_risk"] >= 1

    hist = client.get("/api/investigations").json()
    assert len(hist) == 2 and hist[0]["type"] == "email"

    pdf = client.get(f"/api/investigations/{rep['id']}/pdf")
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"

    assert client.delete(f"/api/investigations/{rep['id']}").status_code == 200
    assert client.get(f"/api/investigations/{rep['id']}").status_code == 404


def test_bad_input_returns_400(client):
    assert client.post("/api/investigate/url", json={"url": "ftp://example.com"}).status_code == 400
    assert client.post("/api/investigate/email", json={"content": ""}).status_code == 422


def test_status_does_not_leak_keys(client):
    data = client.get("/api/status").json()
    assert set(data["integrations"]) == {"google_safe_browsing", "virustotal", "whois"}
    assert all(isinstance(v, bool) for v in data["integrations"].values())
