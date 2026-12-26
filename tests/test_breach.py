import hashlib

import pytest
import requests

from pwcheck.breach import BreachCheckError, breach_count, parse_range_response, sha1_hex, split_hash
from pwcheck.cli import check


class FakeResponse:
    def __init__(self, text, status=200):
        self.text, self.status_code = text, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FakeSession:
    """Stands in for the real service and records exactly what we sent."""

    def __init__(self, text="", status=200, error=None):
        self.text, self.status, self.error = text, status, error
        self.calls = []

    def get(self, url, headers=None, timeout=None):
        self.calls.append({"url": url, "headers": headers})
        if self.error:
            raise self.error
        return FakeResponse(self.text, self.status)


def test_sha1_matches_hashlib():
    assert sha1_hex("password") == hashlib.sha1(b"password").hexdigest().upper()


def test_only_the_five_character_prefix_is_sent():
    full = sha1_hex("password")
    prefix, suffix = split_hash(full)
    session = FakeSession(text=f"{suffix}:42")
    breach_count("password", session=session)

    url = session.calls[0]["url"]
    sent = url.rsplit("/range/", 1)[1]          # the part of the request that depends on the password
    assert sent == prefix and len(sent) == 5
    assert suffix not in url and full not in url


def test_padding_requested():
    session = FakeSession(text="")
    breach_count("anything", session=session)
    assert session.calls[0]["headers"]["Add-Padding"] == "true"


def test_count_found():
    _, suffix = split_hash(sha1_hex("password"))
    body = f"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{suffix}:9659365\r\nFFFF0000:0"
    assert breach_count("password", session=FakeSession(text=body)) == 9659365


def test_not_found_and_padding_lines_ignored():
    body = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:3\nBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:0"
    assert parse_range_response(body, "C" * 35) == 0


def test_network_error_raises_friendly_error():
    session = FakeSession(error=requests.ConnectionError("no internet"))
    with pytest.raises(BreachCheckError):
        breach_count("x", session=session)


def test_http_error_raises_friendly_error():
    with pytest.raises(BreachCheckError):
        breach_count("x", session=FakeSession(status=503))


def test_breached_password_forced_to_very_weak(monkeypatch):
    monkeypatch.setattr("pwcheck.cli.breach_count", lambda pw: 12)
    r = check("harbour-violet-tractor-moonlight")
    assert r["score"] == 0
    assert "appeared in data breaches" in r["warnings"][0]


def test_offline_mode_does_not_call_the_service(monkeypatch):
    def boom(pw):
        raise AssertionError("network used in offline mode")
    monkeypatch.setattr("pwcheck.cli.breach_count", boom)
    assert check("whatever", offline=True)["breach"] == {"checked": False}
