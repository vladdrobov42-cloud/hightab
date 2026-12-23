#!/usr/bin/env python3
"""Public endpoint & security-header monitor (VERIX `deploy/public-check.js` analogue).

Checks the live HTTPS endpoint for availability, HSTS, CSP, nosniff, framing
protection, no-referrer, security.txt and SRI. Exits non-zero on any failure so
systemd / monitoring can alert. Never prints secrets.

    PUBLIC_URL=https://hightab.example.com python deploy/public-check.py
"""
from __future__ import annotations

import os
import sys
import urllib.request

URL = os.environ.get("PUBLIC_URL", "https://hightab.example.com").rstrip("/")
TIMEOUT = float(os.environ.get("PUBLIC_CHECK_TIMEOUT", "10"))

def _csp_ok(v: str) -> bool:
    directives = {}
    for part in v.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, rest = part.partition(" ")
        directives[name] = rest.strip()
    script = directives.get("script-src", "")
    return (
        "'nonce-" in script
        and "'unsafe-inline'" not in script
        and directives.get("base-uri", "") == "'none'"
        and directives.get("require-trusted-types-for", "") == "'script'"
        and "trusted-types" in directives
    )


REQUIRED_HEADERS = {
    "Strict-Transport-Security": lambda v: "max-age=" in v and "includeSubDomains" in v,
    "Content-Security-Policy": _csp_ok,
    "X-Content-Type-Options": lambda v: v.strip().lower() == "nosniff",
    "X-Frame-Options": lambda v: v.strip().upper() == "DENY",
    "Referrer-Policy": lambda v: v.strip().lower() == "no-referrer",
    "Cross-Origin-Opener-Policy": bool,
    "Cross-Origin-Embedder-Policy": bool,
    "Cross-Origin-Resource-Policy": bool,
}


def fetch(path: str):
    req = urllib.request.Request(
        URL + path,
        headers={"User-Agent": "HIGHTAB-monitor/1.0"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", "replace")


def main() -> int:
    errors: list[str] = []
    try:
        status, headers, body = fetch("/")
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL homepage unreachable: {exc.__class__.__name__}")
        return 1
    if status != 200:
        errors.append(f"GET / status={status}")
    required = dict(REQUIRED_HEADERS)
    if not URL.startswith("https://"):
        # Local CI / dev probe over plain HTTP: HSTS is only sent over HTTPS.
        required.pop("Strict-Transport-Security", None)
    for name, predicate in required.items():
        value = headers.get(name) or headers.get(name.lower()) or ""
        if not value or not predicate(value):
            errors.append(f"header {name}: {value[:80] or 'missing'}")
    if 'integrity="sha384-' not in body:
        errors.append("SRI integrity missing in HTML")
    if 'name="csrf-token"' in body or "onsubmit=" in body:
        errors.append("unsafe inline handler / CSRF meta found")

    panel = os.environ.get("ADMIN_URL_PREFIX", "control-tower-7f3a").strip("/")
    for path, needle in (("/.well-known/security.txt", "Contact:"),
                         ("/robots.txt", f"Disallow: /{panel}/"),
                         ("/healthz/", '"status": "ok"')):
        try:
            st, _h, b = fetch(path)
            if st != 200 or needle not in b:
                errors.append(f"{path}: status={st}, needle missing")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path}: {exc.__class__.__name__}")

    if errors:
        for e in errors:
            print("FAIL", e)
        return 1
    print(f"OK {URL} — all public security checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
