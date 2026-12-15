"""
Two independent browser sessions.

A browser sends *one* cookie jar for every tab.  With a single Django session
logging into a second account in another tab overwrites the first login, so a
cached admin tab suddenly carries a guest identity: CSRF tokens die, the panel
gate rejects the request and the owner is locked out of the very panel that
can lift bans.

The site already has a natural boundary — the operator panel lives under
``ADMIN_URL_PREFIX`` and has its own login endpoint.  Requests in that scope
use a separate session cookie; the guest cabinet keeps Django's standard one.
Logging into either area can no longer invalidate the other.
"""
from __future__ import annotations

import time

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore as DBSessionStore
from django.contrib.sessions.middleware import SessionMiddleware
from django.core import signing
from django.utils.cache import patch_vary_headers
from django.utils.http import http_date

LAST_ACCOUNT_FLAG = "ht_last_account"
LAST_ACCOUNT_SALT = "hightab.last-account.v1"
LAST_ACCOUNT_MAX_AGE = 30 * 24 * 60 * 60


class _ScopedSessionStore(DBSessionStore):
    """
    Django signs session payloads with a salt derived from the store class
    name.  Keep the original salt so sessions created before this change (and
    Django's own test client) remain readable.
    """

    @property
    def key_salt(self):
        return "django.contrib.sessions.SessionStore"


class GuestSessionStore(_ScopedSessionStore):
    """Standard site session — keeps Django's default cookie name."""

    cookie_name = settings.SESSION_COOKIE_NAME


class AdminSessionStore(_ScopedSessionStore):
    """Operator-panel session — isolated from guest logins."""

    cookie_name = settings.ADMIN_SESSION_COOKIE_NAME


def admin_scope(path: str) -> bool:
    """True for panel pages and the panel's own login/logout endpoints."""
    panel = f"/{settings.ADMIN_URL_PREFIX.strip('/')}/"
    return (
        path.startswith(panel)
        or path.startswith("/account/admin-login/")
        or path.startswith("/account/admin-logout/")
    )


def read_last_account(request):
    """Return the signed 'last account' cookie or ``None`` (never raises)."""
    raw = request.COOKIES.get(settings.LAST_ACCOUNT_COOKIE)
    if not raw:
        return None
    try:
        data = signing.loads(
            raw, salt=LAST_ACCOUNT_SALT, max_age=LAST_ACCOUNT_MAX_AGE
        )
    except (signing.BadSignature, ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


class DualSessionMiddleware(SessionMiddleware):
    """
    Choose the session *before* auth/CSRF/messages run, and save it back with
    the matching cookie name.  Guest cookie stays unchanged so existing links,
    tests and migrations keep working.
    """

    def process_request(self, request):
        request.ht_admin_scope = admin_scope(request.path)
        store = AdminSessionStore if request.ht_admin_scope else GuestSessionStore
        request.session = store(request.COOKIES.get(store.cookie_name))
        request.session_cookie_name = store.cookie_name

    def process_response(self, request, response):
        try:
            # Written by the user_logged_in signal; consumed once so the hint
            # reflects an actual login, not every authenticated page view.
            hint = request.session.pop(LAST_ACCOUNT_FLAG, None)
            accessed = request.session.accessed
            modified = request.session.modified
            empty = request.session.is_empty()
        except AttributeError:
            return response

        cookie_name = getattr(request, "session_cookie_name", settings.SESSION_COOKIE_NAME)
        need_vary_cookie = False

        if cookie_name in request.COOKIES and empty:
            response.delete_cookie(
                cookie_name,
                path=settings.SESSION_COOKIE_PATH,
                domain=settings.SESSION_COOKIE_DOMAIN,
                samesite=settings.SESSION_COOKIE_SAMESITE,
            )
            need_vary_cookie = True
        else:
            need_vary_cookie = accessed
            if (modified or settings.SESSION_SAVE_EVERY_REQUEST) and not empty:
                if request.session.get_expire_at_browser_close():
                    max_age = None
                    expires = None
                else:
                    max_age = request.session.get_expiry_age()
                    expires = http_date(time.time() + max_age)
                if response.status_code < 500:
                    request.session.save()
                    response.set_cookie(
                        cookie_name,
                        request.session.session_key,
                        max_age=max_age,
                        expires=expires,
                        domain=settings.SESSION_COOKIE_DOMAIN,
                        path=settings.SESSION_COOKIE_PATH,
                        secure=settings.SESSION_COOKIE_SECURE or None,
                        httponly=settings.SESSION_COOKIE_HTTPONLY or None,
                        samesite=settings.SESSION_COOKIE_SAMESITE,
                    )
                    need_vary_cookie = True

        if hint:
            response.set_cookie(
                settings.LAST_ACCOUNT_COOKIE,
                signing.dumps(hint, salt=LAST_ACCOUNT_SALT),
                max_age=LAST_ACCOUNT_MAX_AGE,
                path=settings.SESSION_COOKIE_PATH,
                domain=settings.SESSION_COOKIE_DOMAIN,
                secure=settings.SESSION_COOKIE_SECURE or None,
                httponly=True,
                samesite="Lax",
            )
            need_vary_cookie = True

        if need_vary_cookie:
            patch_vary_headers(response, ("Cookie",))
        return response
