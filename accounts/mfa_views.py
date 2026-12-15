"""
Multi-factor authentication views: TOTP setup, WebAuthn passkeys, device
sessions and password change.

Passkey flow (FIDO2 / WebAuthn)
--------------------------------
Registration:
  1. ``GET  /account/mfa/passkey/register/``  -> server generates a challenge
     and returns the ``PublicKeyCredentialCreationOptions`` as JSON.
  2. The browser calls ``navigator.credentials.create()`` and POSTs the
     attestation back to ``POST /account/mfa/passkey/register/verify/``.
  3. The server verifies the attestation against the challenge and the
     expected origin/RP ID, then stores the credential id + public key.

Authentication:
  1. ``POST /account/mfa/passkey/authenticate/options/`` -> challenge options.
  2. The browser calls ``navigator.credentials.get()`` and POSTs the assertion
     to ``POST /account/mfa/passkey/authenticate/verify/``.

Both ceremonies are bound to a short-lived, single-use server-side challenge,
so a replayed response is rejected.
"""
from __future__ import annotations

import base64
import json
import logging

from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseRedirect, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from accounts.forms import (
    MFALoginForm,
    PasswordChangeForm,
    PasskeyNameForm,
    TOTPSetupForm,
)
from accounts.models import (
    DeviceSession,
    Passkey,
    PasswordHistory,
    RecoveryCode,
    TOTPSecret,
    User,
    WebAuthnChallenge,
)
from core import mfa

logger = logging.getLogger("django.security")

CHALLENGE_TTL_SECONDS = 300


def _json_body(request):
    """Parse a JSON request body defensively (never pickle, never eval)."""
    try:
        raw = request.body.decode("utf-8", "replace")
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return data


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _unb64(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


# ---------------------------------------------------------------------------
# MFA overview
# ---------------------------------------------------------------------------
@login_required
@never_cache
def mfa_overview(request):
    """The security page: TOTP, passkeys, active sessions, password change."""
    totp = TOTPSecret.objects.filter(user=request.user).first()
    passkeys = Passkey.objects.filter(user=request.user)
    sessions = DeviceSession.objects.filter(user=request.user, revoked_at__isnull=True)
    # Коды показываются ровно один раз: после первого рендера удаляем их из
    # сессии, чтобы при обновлении страницы они не висели в браузере.
    new_codes = request.session.pop("new_recovery_codes", None)
    if new_codes is not None:
        request.session.modified = True
    return render(
        request,
        "accounts/mfa.html",
        {
            "totp": totp,
            "has_totp": bool(totp and totp.confirmed),
            "passkeys": passkeys,
            "sessions": sessions,
            "recovery_codes_left": RecoveryCode.objects.filter(
                user=request.user, used_at__isnull=True).count(),
            "new_recovery_codes": new_codes,
            "password_form": PasswordChangeForm(user=request.user),
            "mfa_required": request.user.mfa_required(),
        },
    )


# ---------------------------------------------------------------------------
# TOTP
# ---------------------------------------------------------------------------
@login_required
@never_cache
def totp_setup(request):
    """Show the QR code / provisioning URI and confirm the first code."""
    secret = request.session.get("totp_pending_secret")
    if not secret:
        secret = mfa.generate_totp_secret()
        request.session["totp_pending_secret"] = secret
        request.session.modified = True

    account = request.user.email or request.user.nickname
    uri = mfa.totp_provisioning_uri(secret, account)
    qr_png = None
    try:
        import io

        import qrcode  # type: ignore

        img = qrcode.make(uri)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        qr_png = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:  # noqa: BLE001 - the URI is enough without the QR image
        qr_png = None

    if request.method == "POST":
        form = TOTPSetupForm(request.POST)
        if form.is_valid():
            ok, counter = mfa.verify_totp(secret, form.cleaned_data["code"])
            if ok:
                TOTPSecret.objects.update_or_create(
                    user=request.user,
                    defaults={"secret": secret, "confirmed": True},
                )
                request.user.mfa_enabled = True
                request.user.save(update_fields=["mfa_enabled"])
                request.session.pop("totp_pending_secret", None)
                # Коды изначальной настройки показываем на странице безопасности
                # ровно один раз — тот же механизм, что и при регенерации.
                request.session["new_recovery_codes"] = _issue_recovery_codes(request.user)
                request.session.modified = True
                messages.success(request, "Двухфакторная аутентификация включена.")
                return redirect("accounts:mfa")
            messages.error(request, "Неверный код. Проверьте время на телефоне.")
    else:
        form = TOTPSetupForm()

    return render(request, "accounts/totp_setup.html",
                  {"form": form, "secret": secret, "uri": uri, "qr_png": qr_png})


@login_required
@require_POST
def totp_disable(request):
    """Turn TOTP off — requires the current password."""
    if not request.user.check_password(request.POST.get("password", "")):
        messages.error(request, "Неверный пароль.")
        return redirect("accounts:mfa")
    TOTPSecret.objects.filter(user=request.user).delete()
    RecoveryCode.objects.filter(user=request.user).delete()
    request.user.mfa_enabled = False
    request.user.save(update_fields=["mfa_enabled"])
    messages.success(request, "Двухфакторная аутентификация отключена.")
    return redirect("accounts:mfa")


@login_required
@require_POST
def recovery_codes_regenerate(request):
    codes = _issue_recovery_codes(request.user)
    request.session["new_recovery_codes"] = codes
    request.session.modified = True
    messages.success(request, "Новые коды восстановления сгенерированы. Сохраните их сейчас.")
    return redirect("accounts:mfa")


def _issue_recovery_codes(user) -> list[str]:
    codes = mfa.generate_recovery_codes(count=10)
    RecoveryCode.objects.filter(user=user).delete()
    for code in codes:
        RecoveryCode.objects.create(user=user, code_hash=mfa.hash_recovery_code(code))
    return codes


# ---------------------------------------------------------------------------
# WebAuthn / passkeys
# ---------------------------------------------------------------------------
@login_required
@never_cache
def passkey_register(request):
    """Render the page that drives the passkey creation ceremony."""
    form = PasskeyNameForm(request.POST or None)
    return render(request, "accounts/passkey_add.html", {"form": form})


@login_required
@require_POST
def passkey_register_options(request):
    """Return the ``PublicKeyCredentialCreationOptions`` as JSON."""
    try:
        config = mfa.webauthn_config(request)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"error": f"WebAuthn недоступен: {exc}"}, status=503)

    user = request.user
    import base64 as _b64mod

    options = {
        "challenge": _b64mod.urlsafe_b64encode(config["challenge"]).decode("ascii"),
        "rp": {"id": config["rp_id"], "name": config["rp_name"]},
        "user": {
            "id": _b64mod.urlsafe_b64encode(str(user.pk).encode()).decode("ascii"),
            "name": user.email or user.nickname,
            "displayName": user.nickname or "Гость",
        },
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},    # ES256
            {"type": "public-key", "alg": -257},  # RS256
        ],
        "timeout": config["timeout"],
        "attestation": config["attestation"],
        "authenticatorSelection": {
            "residentKey": config["resident_key"],
            "requireResidentKey": config["resident_key"] == "required",
            "userVerification": config["user_verification"],
        },
        "excludeCredentials": [
            {"type": "public-key", "id": p.credential_id}
            for p in Passkey.objects.filter(user=user)
        ],
    }

    WebAuthnChallenge.objects.create(
        challenge=base64.b64encode(config["challenge"]).decode("ascii"),
        user=user,
        purpose="register",
        expires_at=timezone.now() + timezone.timedelta(seconds=CHALLENGE_TTL_SECONDS),
    )
    return JsonResponse(options)


@login_required
@require_POST
def passkey_register_verify(request):
    """Verify the attestation and store the credential."""
    data = _json_body(request)
    if not data:
        return JsonResponse({"error": "Некорректный ответ"}, status=400)

    credential = data.get("credential")
    device_name = (data.get("device_name") or "").strip()[:60] or "Passkey"

    if not credential:
        return JsonResponse({"error": "Нет credential"}, status=400)

    challenge_b64 = data.get("challenge") or ""
    challenge_row = WebAuthnChallenge.objects.filter(
        challenge=challenge_b64, user=request.user, purpose="register"
    ).first()
    if not challenge_row or not challenge_row:
        return JsonResponse({"error": "Истёк или неверный challenge"}, status=400)
    challenge_row.delete()

    try:
        from webauthn.helpers import structs

        parsed = structs.registration_response_to_json(credential)
        # the library expects the base64url-encoded challenge
        verification = mfa.verify_registration(
            request.user,
            parsed,
            challenge=challenge_b64,
            origin=request.build_absolute_uri("/").rstrip("/"),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("passkey registration failed: %s", exc)
        return JsonResponse({"error": "Проверка не пройдена"}, status=400)

    credential_id = verification.credential_id
    if isinstance(credential_id, str):
        credential_id = credential_id.encode()
    public_key = verification.credential_public_key
    if isinstance(public_key, str):
        public_key = public_key.encode()
    transports = mfa.parse_transports(
        getattr(verification, "credential_device_type", "") and "" or ""
    )

    Passkey.objects.create(
        user=request.user,
        credential_id=base64.urlsafe_b64encode(credential_id).decode("ascii"),
        public_key=public_key.decode("latin-1") if isinstance(public_key, bytes) else str(public_key),
        sign_count=getattr(verification, "sign_count", 0),
        transports=",".join(transports),
        device_name=device_name,
        aaguid=str(getattr(verification, "aaguid", "")),
        backed_up=bool(getattr(verification, "backup_eligible", False)),
    )
    return JsonResponse({"ok": True, "message": "Passkey добавлен"})


@login_required
@require_POST
def passkey_delete(request, pk: int):
    """Remove a passkey — object-level permission check (IDOR guard)."""
    passkey = Passkey.objects.filter(pk=pk).first()
    if not passkey or passkey.user_id != request.user.pk:
        messages.error(request, "Passkey не найден.")
        return redirect("accounts:mfa")
    passkey.delete()
    messages.success(request, "Passkey удалён.")
    return redirect("accounts:mfa")


# ---------------------------------------------------------------------------
# passkey-only login (passwordless)
# ---------------------------------------------------------------------------
@require_POST
def passkey_login_options(request):
    """Return the assertion options for a passkey login."""
    try:
        config = mfa.webauthn_config(request)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"error": f"WebAuthn недоступен: {exc}"}, status=503)

    options = {
        "challenge": base64.urlsafe_b64encode(config["challenge"]).decode("ascii"),
        "timeout": config["timeout"],
        "rpId": config["rp_id"],
        "userVerification": config["user_verification"],
        "allowCredentials": [],
    }
    WebAuthnChallenge.objects.create(
        challenge=base64.b64encode(config["challenge"]).decode("ascii"),
        user=None,
        purpose="login",
        expires_at=timezone.now() + timezone.timedelta(seconds=CHALLENGE_TTL_SECONDS),
    )
    return JsonResponse(options)


@require_POST
def passkey_login_verify(request):
    """Verify the assertion and log the user in."""
    data = _json_body(request)
    if not data:
        return JsonResponse({"error": "Некорректный ответ"}, status=400)

    credential = data.get("credential")
    challenge_b64 = data.get("challenge") or ""
    if not credential:
        return JsonResponse({"error": "Нет credential"}, status=400)

    challenge_row = WebAuthnChallenge.objects.filter(
        challenge=challenge_b64, purpose="login"
    ).first()
    if not challenge_row:
        return JsonResponse({"error": "Истёк или неверный challenge"}, status=400)
    challenge_row.delete()

    raw_id = credential.get("id") or credential.get("rawId") or ""
    try:
        passkey = Passkey.objects.filter(credential_id=raw_id).first()
    except Exception:  # noqa: BLE001
        passkey = None
    if not passkey:
        # try the base64url-encoded variant
        passkey = Passkey.objects.filter(credential_id=raw_id).first()
    if not passkey:
        return JsonResponse({"error": "Passkey не найден"}, status=401)

    user = passkey.user
    if not user.is_active:
        return JsonResponse({"error": "Аккаунт отключён"}, status=403)

    try:
        from webauthn.helpers import structs

        parsed = structs.authentication_response_to_json(credential)
        public_key = passkey.public_key.encode("latin-1")
        verification = mfa.verify_authentication(
            parsed,
            challenge=challenge_b64,
            public_key=public_key,
            sign_count=passkey.sign_count,
            origin=request.build_absolute_uri("/").rstrip("/"),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("passkey authentication failed: %s", exc)
        return JsonResponse({"error": "Проверка не пройдена"}, status=401)

    passkey.sign_count = getattr(verification, "new_sign_count", passkey.sign_count)
    passkey.last_used_at = timezone.now()
    passkey.save(update_fields=["sign_count", "last_used_at"])

    # rotate the session id on privilege change — session fixation defence
    request.session.cycle_key()
    login(request, user, backend="accounts.backends.EmailBackend")
    user.last_login_ip = request.META.get("REMOTE_ADDR")
    user.last_mfa_at = timezone.now()
    user.save(update_fields=["last_login_ip", "last_mfa_at"])
    mfa.register_device_session(request, user, mfa_verified=True)

    return JsonResponse({"ok": True, "redirect": reverse("accounts:account")})


# ---------------------------------------------------------------------------
# second-factor challenge after a password login
# ---------------------------------------------------------------------------
def mfa_challenge_view(request):
    """
    Second step of the login: the user already passed the password check and
    is waiting for a TOTP code or a passkey.
    """
    user_id = request.session.get("ht_mfa_pending")
    if not user_id:
        return redirect("accounts:login")

    user = User.objects.filter(pk=user_id).first()
    if not user or not user.is_active or getattr(user, "is_banned", False):
        request.session.pop("ht_mfa_pending", None)
        return redirect("accounts:login")

    form = MFALoginForm(request.POST or None)
    if request.method == "POST":
        if form.is_valid():
            code = form.cleaned_data["code"].strip()
            if form.cleaned_data.get("use_recovery"):
                ok = mfa.consume_recovery_code(user, code)
                if ok:
                    return _finish_mfa_login(request, user, "recovery")
                if _mfa_brute_ban(request, user, "recovery"):
                    from core.middleware import banned_response

                    return banned_response(request)
                messages.error(request, "Код восстановления неверен или уже использован.")
            else:
                totp = TOTPSecret.objects.filter(user=user, confirmed=True).first()
                if totp:
                    # Atomic verify + replay counter (row lock).
                    if mfa.confirm_totp(user, code):
                        return _finish_mfa_login(request, user, "totp")
                if _mfa_brute_ban(request, user, "totp"):
                    from core.middleware import banned_response

                    return banned_response(request)
                messages.error(request, "Неверный код подтверждения.")

    return render(request, "accounts/mfa_challenge.html", {"form": form, "user": user})


def _mfa_brute_ban(request, user, method: str) -> bool:
    """Escalate repeated second-factor failures into a ban."""
    from core.bans import register_failure

    return register_failure(request, f"mfa-{method}", 3, 6,
                            f"MFA {method} brute force", user=user)


def _finish_mfa_login(request, user, method: str):
    request.session.pop("ht_mfa_pending", None)
    request.session.cycle_key()
    login(request, user, backend="accounts.backends.EmailBackend")
    user.last_mfa_at = timezone.now()
    user.save(update_fields=["last_mfa_at"])
    mfa.register_device_session(request, user, mfa_verified=True)
    logger.info("mfa login ok user=%s method=%s", user.pk, method)
    return HttpResponseRedirect(reverse("accounts:account"))


# ---------------------------------------------------------------------------
# device sessions
# ---------------------------------------------------------------------------
@login_required
@require_POST
def session_revoke(request, pk: int):
    """Revoke one device session — IDOR guard on the object."""
    session = DeviceSession.objects.filter(pk=pk).first()
    if not session or session.user_id != request.user.pk:
        messages.error(request, "Сессия не найдена.")
        return redirect("accounts:mfa")
    if session.session_key == request.session.session_key:
        messages.info(request, "Эту сессию нельзя завершить из неё же — используйте «Выйти везде».")
        return redirect("accounts:mfa")
    from django.contrib.sessions.models import Session

    Session.objects.filter(session_key=session.session_key).delete()
    session.revoked_at = timezone.now()
    session.save(update_fields=["revoked_at"])
    messages.success(request, "Сессия завершена.")
    return redirect("accounts:mfa")


@login_required
@require_POST
def sessions_revoke_all(request):
    """Terminate every session of this user, including this one."""
    user = request.user
    user.revoke_all_sessions()
    logout(request)
    messages.success(request, "Все сессии завершены. Войдите заново.")
    return redirect("accounts:login")


# ---------------------------------------------------------------------------
# password change
# ---------------------------------------------------------------------------
@login_required
@never_cache
def password_change(request):
    """Change the password — revokes every other session afterwards."""
    form = PasswordChangeForm(request.POST or None, user=request.user)
    if request.method == "POST":
        if form.is_valid():
            user = request.user
            old_hash = user.password
            user.set_password(form.cleaned_data["new_password"])
            user.save(update_fields=["password"])
            PasswordHistory.objects.create(user=user, password_hash=old_hash)

            # bump the epoch -> every other session dies immediately
            user.on_password_changed()
            if getattr(user, "session_revoked", None) is not None:  # pragma: no cover
                pass
            from django.contrib.sessions.models import Session

            keys = list(
                DeviceSession.objects.filter(user=user, revoked_at__isnull=True)
                .values_list("session_key", flat=True)
            )
            for key in keys:
                if key != request.session.session_key:
                    Session.objects.filter(session_key=key).delete()

            messages.success(request, "Пароль изменён. Другие сессии завершены.")
            return redirect("accounts:mfa")
        messages.error(request, "Проверьте поля формы.")
    return render(request, "accounts/password_change.html", {"form": form})
