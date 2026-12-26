import pytest

from pwcheck.web import app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("pwcheck.cli.breach_count", lambda pw: 0)
    app.config["TESTING"] = True
    return app.test_client()


def test_page_loads_with_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Password Breach Checker" in r.data
    assert r.headers["Cache-Control"] == "no-store"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]


def test_api_returns_analysis(client):
    r = client.post("/api/check", json={"password": "harbour-violet-tractor-moonlight"})
    data = r.get_json()
    assert r.status_code == 200
    assert data["score"] == 3
    assert data["breach"] == {"checked": True, "count": 0}
    assert "password" not in data  # the password is never echoed back


def test_api_rejects_empty_and_too_long(client):
    assert client.post("/api/check", json={"password": ""}).status_code == 400
    assert client.post("/api/check", json={"password": "a" * 300}).status_code == 400
    assert client.post("/api/check", data="not json").status_code == 400
