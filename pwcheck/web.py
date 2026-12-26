"""Small local web page for the password checker.

Runs only on this computer (127.0.0.1). The password is sent from the
browser to this local server, analysed, and never stored or logged. Only
the 5-character hash prefix goes out to the breach service.

Start it with:  python -m pwcheck.web
"""

import logging
import os

from flask import Flask, jsonify, render_template, request

from .cli import check

app = Flask(__name__)
app.json.sort_keys = False  # keep crack times in order: online, slow hash, fast hash
logging.getLogger("werkzeug").setLevel(logging.WARNING)  # no request lines in the console

MAX_LENGTH = 256


@app.after_request
def security_headers(response):
    response.headers["Cache-Control"] = "no-store"          # never cache results
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/check")
def api_check():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not isinstance(password, str) or not password:
        return jsonify(error="Please enter a password."), 400
    if len(password) > MAX_LENGTH:
        return jsonify(error=f"Passwords longer than {MAX_LENGTH} characters are not checked."), 400
    offline = bool(data.get("offline"))
    return jsonify(check(password, offline=offline))


def main():
    port = int(os.environ.get("PORT", "5000"))
    print(f"Password checker running at http://127.0.0.1:{port}  (press Ctrl+C to stop)")
    app.run(host="127.0.0.1", port=port, debug=False)


if __name__ == "__main__":
    main()
