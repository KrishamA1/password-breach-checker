"""Check whether a password appears in known data breaches, privately.

Uses the free Have I Been Pwned "Pwned Passwords" range API with
k-anonymity:

1. The password is hashed with SHA-1 on this computer.
2. Only the FIRST 5 characters of the hash are sent (for example "21BD1").
3. The service replies with every breached hash that starts with those
   5 characters (hundreds of them), plus how often each was seen.
4. This program looks for the rest of the hash in that list, locally.

The service never sees the password or its full hash, and cannot tell
which of the hundreds of returned hashes (if any) we were looking for.
"Add-Padding" asks the service to add fake entries so even the size of the
reply gives nothing away.
"""

import hashlib

import requests

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "password-breach-checker/1.0 (educational project)"


class BreachCheckError(Exception):
    """The breach service could not be reached or replied with an error."""


def sha1_hex(password):
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def split_hash(full_hash):
    """Split a SHA-1 hash into the 5-character prefix we send and the suffix we keep."""
    return full_hash[:5], full_hash[5:]


def parse_range_response(text, suffix):
    """Find our suffix in the 'SUFFIX:COUNT' lines. Padding lines have count 0."""
    for line in text.splitlines():
        candidate, _, count = line.strip().partition(":")
        if candidate.upper() == suffix:
            return int(count or 0)
    return 0


def breach_count(password, session=None, timeout=10):
    """Return how many times the password appears in known breaches (0 = not found)."""
    prefix, suffix = split_hash(sha1_hex(password))
    http = session or requests.Session()
    try:
        response = http.get(
            API_URL.format(prefix=prefix),
            headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
            timeout=timeout,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise BreachCheckError(f"Could not reach the breach service: {exc}") from exc
    return parse_range_response(response.text, suffix)
