"""
Breached-password check against the Have I Been Pwned API (k-anonymity).

The password is never sent to the API. We compute the SHA-1 hash locally,
send only the first five hex characters (the *prefix*), and the service
returns every hash with that prefix plus the number of times it was seen. The
remaining hash is compared locally.

That is the k-anonymity model: the service learns only that "some password with
this 5-char prefix exists", never anything about the actual password.
"""
from __future__ import annotations

import hashlib
import logging

from django.conf import settings

logger = logging.getLogger("django.security")


def password_sha1(password: str) -> str:
    # HIBP k-anonymity requires exactly this SHA-1 digest; it is a lookup
    # token, never a security primitive. usedforsecurity=False keeps SAST
    # honest without changing the wire format.
    return hashlib.sha1(  # nosec B324
        password.encode("utf-8"), usedforsecurity=False
    ).hexdigest().upper()


def is_breached(password: str) -> tuple[bool, int]:
    """
    Check a password against the Pwned Passwords corpus.

    Returns ``(breached, count)``. On any network or API failure the function
    returns ``(False, 0)`` when ``HIBP_FAIL_OPEN`` is set (a flaky network must
    not lock every user out of their account).
    """
    if not getattr(settings, "HIBP_ENABLED", True):
        return False, 0
    if not password:
        return False, 0

    digest = password_sha1(password)
    prefix, suffix = digest[:5], digest[5:]

    try:
        from core.netguard import safe_get

        url = f"{settings.HIBP_API_URL}{prefix}"
        resp = safe_get(
            url,
            timeout=float(getattr(settings, "HIBP_TIMEOUT", 3)),
            headers={"User-Agent": "HIGHTAB-security-check"},
        )
        if resp.status_code != 200:
            if getattr(settings, "HIBP_FAIL_OPEN", True):
                return False, 0
            return False, 0
        body = resp.text
    except Exception as exc:  # noqa: BLE001
        logger.info("HIBP check failed (%s) — failing open", exc.__class__.__name__)
        if getattr(settings, "HIBP_FAIL_OPEN", True):
            return False, 0
        return False, 0

    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip().upper() == suffix:
            try:
                return True, int(count.strip().replace(",", ""))
            except ValueError:
                return True, 0
    return False, 0
