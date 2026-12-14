"""
TOTP (RFC 6238), recovery codes and WebAuthn / FIDO2 passkeys.

Design notes
------------
* The TOTP seed is generated with ``secrets`` and stored encrypted.
* Codes are verified with a ±1 step drift (30 s per step) and the last used
  counter is stored, so the same code cannot be replayed inside its window.
* Recovery codes are single-use, stored hashed (Argon2id via Django's
  ``make_password``), and are shown to the user exactly once.
* Passkeys use the ``webauthn`` library. The private key stays on the
  authenticator (Touch ID / Windows Hello / security key); the server only
  stores the credential id and the public key.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
from datetime import timedelta
from importlib import import_module

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.db import transaction
from django.utils import timezone

logger = logging.getLogger("django.security")

TOTP_STEP = 30
TOTP_DIGITS = 6


# ---------------------------------------------------------------------------
# TOTP
# ---------------------------------------------------------------------------
def generate_totp_secret(length: int = 32) -> str:
    """Return a base32 TOTP seed (``pyotp``-compatible)."""
    import pyotp

    return pyotp.random_base32(length)


def totp_provisioning_uri(secret: str, account_name: str) -> str:
    """The ``otpauth://`` URI that authenticator apps scan as a QR code."""
    import pyotp

    issuer = getattr(settings, "TOTP_ISSUER", "HIGHTAB")
    return pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_STEP).provisioning_uri(
        name=account_name, issuer_name=issuer
    )


def verify_totp(secret: str, code: str, last_counter: int = -1) -> tuple[bool, int]:
    """
    Verify a TOTP code.

    Returns ``(ok, counter)``. ``counter`` is the step that matched, so the
    caller can store it and reject a replay of the same code.
    """
    if not secret or not code:
        return False, -1
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != TOTP_DIGITS:
        return False, -1
    try:
        key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    except Exception:  # noqa: BLE001
        return False, -1

    now = int(timezone.now().timestamp())
    window = int(getattr(settings, "TOTP_VALID_WINDOW", 1))
    counter = now // TOTP_STEP
    for drift in range(-window, window + 1):
        current = counter + drift
        if current <= last_counter:
            continue          # already used — replay
        msg = struct.pack(">Q", current)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10**TOTP_DIGITS
        if hmac.compare_digest(f"{code_int:0{TOTP_DIGITS}d}", code):
            return True, current
    return False, -1


# ---------------------------------------------------------------------------
# recovery codes
# ---------------------------------------------------------------------------
def generate_recovery_codes(count: int = 10) -> list[str]:
    """Return readable single-use recovery codes (shown once)."""
    codes = []
    for _ in range(count):
        raw = secrets.token_urlsafe(9)
        codes.append(f"{raw[:5]}-{raw[5:9]}-{raw[9:12]}".upper())
    return codes


def hash_recovery_code(code: str) -> str:
    return make_password(code.strip().upper())


def consume_recovery_code(user, code: str) -> bool:
    """
    Atomically consume a single-use recovery code.

    Without the row lock two parallel requests both see ``used_at is NULL``
    and both accept the same code — a race that defeats single-use semantics.
    """
    from accounts.models import RecoveryCode

    normalised = code.strip().upper()
    with transaction.atomic():
        rows = list(
            RecoveryCode.objects.select_for_update().filter(user=user, used_at__isnull=True)
        )
        for rc in rows:
            if check_password(normalised, rc.code_hash):
                rc.used_at = timezone.now()
                rc.save(update_fields=["used_at"])
                return True
    return False


def confirm_totp(user, code: str) -> bool:
    """
    Verify a TOTP code and persist its counter under a row lock.

    The counter is the replay guard.  Checking it and saving it in separate
    statements leaves a window in which two simultaneous logins can accept the
    same 30-second code; ``SELECT … FOR UPDATE`` closes that window.
    """
    from accounts.models import TOTPSecret

    with transaction.atomic():
        totp = TOTPSecret.objects.select_for_update().filter(
            user=user, confirmed=True).first()
        if totp is None:
            return False
        ok, counter = verify_totp(totp.secret, code, totp.last_used_counter)
        if ok:
            totp.last_used_counter = counter
            totp.last_used_at = timezone.now()
            totp.save(update_fields=["last_used_counter", "last_used_at"])
        return ok


# ---------------------------------------------------------------------------
# WebAuthn / passkeys
# ---------------------------------------------------------------------------
def webauthn_config(request=None):
    """
    Build the WebAuthn relying-party configuration.

    The RP ID must be the registrable domain of the site — a browser refuses
    any other value, which is what prevents a third party from minting a
    credential for our origin.
    """
    from webauthn import generate_challenge, structs
    from webauthn.helpers import exceptions
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )

    rp_id = getattr(settings, "WEBAUTHN_RP_ID", "")
    origins = [o for o in getattr(settings, "WEBAUTHN_ORIGIN", "").split(",") if o]
    if request is not None:
        host = request.get_host()
        if not rp_id:
            rp_id = host
        if not origins:
            scheme = "https" if request.is_secure() else "http"
            origins = [f"{scheme}://{host}"]
    if not rp_id:
        raise exceptions.InvalidConfiguration("WEBAUTHN_RP_ID is not configured")
    if not origins:
        raise exceptions.InvalidConfiguration("WEBAUTHN_ORIGIN is not configured")

    return {
        "challenge": generate_challenge(),
        "rp_id": rp_id,
        "rp_name": getattr(settings, "WEBAUTHN_RP_NAME", "HIGHTAB"),
        "origins": origins,
        "timeout": int(getattr(settings, "WEBAUTHN_TIMEOUT_MS", 60000)),
        "user_verification": getattr(settings, "WEBAUTHN_USER_VERIFICATION", "preferred"),
        "resident_key": getattr(settings, "WEBAUTHN_RESIDENT_KEY", "required"),
        "attestation": getattr(settings, "WEBAUTHN_ATTESTATION", "none"),
    }


def verify_registration(user, credential, challenge: str, origin: str | None = None):
    """
    Verify a WebAuthn registration response.

    Returns the credential id (bytes) on success, raises
    ``webauthn.helpers.exceptions.InvalidRegistrationResponse`` otherwise.
    """
    from webauthn import verify_registration_response
    from webauthn.helpers import structs

    rp_id = getattr(settings, "WEBAUTHN_RP_ID", "")
    origins = [o for o in getattr(settings, "WEBAUTHN_ORIGIN", "").split(",") if o]
    if origin:
        origins = [origin]

    return verify_registration_response(
        credential=credential,
        expected_challenge=challenge,
        expected_origin=origins[0] if origins else None,
        expected_rp_id=rp_id,
        require_user_verification=getattr(settings, "WEBAUTHN_USER_VERIFICATION", "preferred")
        == "required",
    )


def verify_authentication(credential, challenge: str, public_key: bytes,
                          sign_count: int, origin: str | None = None):
    """
    Verify a WebAuthn authentication response.

    Raises on failure, returns the new signature counter on success.
    """
    from webauthn import verify_authentication_response

    rp_id = getattr(settings, "WEBAUTHN_RP_ID", "")
    origins = [o for o in getattr(settings, "WEBAUTHN_ORIGIN", "").split(",") if o]
    if origin:
        origins = [origin]

    return verify_authentication_response(
        credential=credential,
        expected_challenge=challenge,
        expected_origin=origins[0] if origins else None,
        expected_rp_id=rp_id,
        credential_public_key=public_key,
        credential_current_sign_count=sign_count,
        require_user_verification=getattr(settings, "WEBAUTHN_USER_VERIFICATION", "preferred")
        == "required",
    )


def parse_transports(raw: str) -> list[str]:
    """Parse the transports list returned by the authenticator."""
    allowed = {"usb", "nfc", "ble", "internal", "hybrid", "cable"}
    out = []
    for item in (raw or "").split(","):
        item = item.strip().lower()
        if item in allowed:
            out.append(item)
    return out


def revoke_all_sessions(user) -> int:
    """Invalidate every other session of this user (password change, logout-all)."""
    from accounts.models import DeviceSession
    from django.contrib.sessions.models import Session

    now = timezone.now()
    # Collect first, then revoke: updating ``revoked_at`` before reading the
    # keys made the second query empty, so Django's Session rows survived and
    # "log out everywhere" only updated our bookkeeping table.
    keys = list(
        DeviceSession.objects.filter(user=user, revoked_at__isnull=True)
        .values_list("session_key", flat=True)
    )
    updated = DeviceSession.objects.filter(
        user=user, revoked_at__isnull=True
    ).update(revoked_at=now)
    for key in keys:
        Session.objects.filter(session_key=key).delete()
    return updated


def register_device_session(request, user, mfa_verified: bool = False) -> None:
    """Record the current session so it can be listed and revoked later."""
    from accounts.models import DeviceSession
    from core.middleware import client_ip, device_fingerprint

    fp = device_fingerprint(request)
    session_key = request.session.session_key or ""
    if not session_key:
        return
    DeviceSession.objects.update_or_create(
        session_key=session_key,
        defaults={
            "user": user,
            "device_label": _device_label(request),
            "ip": client_ip(request),
            "fingerprint": fp["user_agent_hash"],
            "user_agent": request.headers.get("User-Agent", "")[:300],
            "revoked_at": None,
            "mfa_verified": mfa_verified,
        },
    )
    _enforce_session_limit(user, keep=session_key)


def _enforce_session_limit(user, keep: str) -> None:
    """
    Вытеснить самые старые сессии сверх лимита.

    Ограничение нужно не для удобства, а как реакция на утечку: если токен
    украли, у злоумышленника появляется лишняя сессия — и она вытесняет
    либо вытесняется. Владелец видит незнакомое устройство в списке и
    отзывает его, а не обнаруживает это через месяц.
    """
    from django.conf import settings

    from accounts.models import DeviceSession

    limit = getattr(settings, "MAX_CONCURRENT_SESSIONS", 5)
    if not limit or limit <= 0:
        return

    active = list(
        DeviceSession.objects.filter(user=user, revoked_at__isnull=True)
        .order_by("-last_seen_at")
        .values_list("pk", "session_key")
    )
    if len(active) <= limit:
        return

    stale = active[limit:]
    stale_keys = [key for _, key in stale if key and key != keep]
    DeviceSession.objects.filter(pk__in=[pk for pk, _ in stale]).update(
        revoked_at=timezone.now()
    )
    if stale_keys:
        # Удаляем и саму серверную сессию, иначе она продолжит работать:
        # запись в DeviceSession — это только учёт, а не механизм блокировки.
        SessionStore = import_module(settings.SESSION_ENGINE).SessionStore
        for key in stale_keys:
            SessionStore(key).delete()


def _device_label(request) -> str:
    ua = request.headers.get("User-Agent", "")
    if "iPhone" in ua or "iPad" in ua:
        return "iOS"
    if "Android" in ua:
        return "Android"
    if "Windows" in ua:
        return "Windows"
    if "Macintosh" in ua or "Mac OS" in ua:
        return "macOS"
    if "Linux" in ua:
        return "Linux"
    return "Неизвестное устройство"


def password_age_ok(last_change: timedelta | None) -> bool:
    """True when the password is younger than the configured max age."""
    max_days = int(getattr(settings, "PASSWORD_MAX_AGE_DAYS", 0) or 0)
    if max_days <= 0:
        return True
    if last_change is None:
        return False
    return last_change < timedelta(days=max_days)
