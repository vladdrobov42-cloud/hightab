"""
Views for guests (registration / login / cabinet) and the admin gate.

Session handling
----------------
* ``login()`` is always followed by ``session.cycle_key()`` — the session id
  changes on every privilege change, which defeats session fixation.
* When a user has MFA enabled, the login stops at the MFA challenge view and
  the account is only authenticated after the second factor succeeds.
* A successful login registers a ``DeviceSession`` so the user can see and
  revoke their active devices.
"""
from __future__ import annotations

import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden, HttpResponseRedirect
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods

from accounts.forms import AdminLoginForm, LoginForm, ProfileForm, RegisterForm
from club.models import AuditLog, Booking
from core import mfa
from core.middleware import client_ip, rate_limit, subnet_of
from core.sessions import read_last_account

logger = logging.getLogger("django.security")


def _audit(event: str, request, actor: str = "", details: str = "") -> None:
    try:
        AuditLog.objects.create(event=event, actor=actor[:120], ip=client_ip(request),
                               details=details[:400])
    except Exception:  # noqa: BLE001 - never break a request because of logging
        logger.exception("audit log failed")


def _blocked_account_response(request):
    """Explain a blocked account at the login form instead of a generic error."""
    from accounts.models import User
    from core.middleware import banned_response

    email = (request.POST.get("email") or "").strip()
    user = User.objects.get_by_email(email)
    if user is None or not (getattr(user, "is_banned", False) or user.is_locked):
        return None
    reason = getattr(user, "ban_reason", "") or (
        "Временная блокировка: слишком много неудачных попыток входа"
    )
    expires = (
        user.locked_until.strftime("%d.%m.%Y %H:%M")
        if getattr(user, "locked_until", None) else "уточните у администратора"
    )
    return banned_response(request, reason, "Аккаунт", expires)


def _safe_next(request, fallback: str = "/account/") -> str:
    nxt = request.POST.get("next") or request.GET.get("next") or ""
    if nxt.startswith("/") and not nxt.startswith("//"):
        return nxt
    return fallback


def _rate_key(prefix: str, request, extra: str = "") -> str:
    ip = client_ip(request)
    return f"{prefix}:{ip}:{subnet_of(ip)}:{extra}"


# ---------------------------------------------------------------- registration
@sensitive_post_parameters("password", "password2")
@require_http_methods(["GET", "POST"])
def register_view(request):
    if request.user.is_authenticated:
        return redirect("accounts:account")

    _last = read_last_account(request)
    _initial = ({"email": _last["email"]}
                if _last and _last.get("scope") == "guest" and _last.get("email")
                else None)
    form = RegisterForm(request.POST or None, initial=_initial)
    if request.method == "POST":
        from core.bans import honeypot_hit
        from core.middleware import banned_response

        if honeypot_hit(request):
            return banned_response(request)
        limit = int(getattr(settings, "RATE_LIMIT_REGISTER", 5))
        if not rate_limit(_rate_key("reg", request), limit, 3600):
            messages.error(request, "Слишком много попыток регистрации. Попробуйте позже.")
            _audit("register_rate_limited", request)
            return render(request, "accounts/register.html",
                          {"form": form, "mode": "register"}, status=429)
        if form.is_valid():
            user = form.save()
            # rotate the session id — session fixation defence
            request.session.cycle_key()
            login(request, user, backend="accounts.backends.EmailBackend")
            mfa.register_device_session(request, user)
            _audit("register", request, actor=user.nickname)
            messages.success(request, "Карта гостя создана. +60 бонусных минут начислено.")
            return redirect("accounts:account")
        messages.error(request, "Проверьте выделенные поля.")
    return render(request, "accounts/register.html", {"form": form, "mode": "register"})


# ---------------------------------------------------------------------- login
@sensitive_post_parameters("password")
@require_http_methods(["GET", "POST"])
def login_view(request):
    if request.user.is_authenticated:
        return redirect("accounts:account")

    _last = read_last_account(request)
    _initial = ({"email": _last["email"]}
                if _last and _last.get("scope") == "guest" and _last.get("email")
                else None)
    form = LoginForm(request.POST or None, initial=_initial)
    if request.method == "POST":
        limit = int(getattr(settings, "RATE_LIMIT_LOGIN", 10))
        if not rate_limit(_rate_key("login", request), limit, 600):
            messages.error(request, "Слишком много попыток входа. Подождите 10 минут.")
            _audit("login_rate_limited", request, details=request.POST.get("email", "")[:60])
            return render(request, "accounts/register.html",
                          {"form": form, "mode": "login"}, status=429)

        if form.is_valid():
            from django.contrib.auth import authenticate

            blocked = _blocked_account_response(request)
            if blocked is not None:
                return blocked
            user = authenticate(
                request,
                username=form.cleaned_data["email"],
                password=form.cleaned_data["password"],
            )
            if user is not None:
                # Staff accounts must pass the admin door, not this one: a
                # stolen operator password should never yield a session with
                # panel rights, and this route has no second-factor step.
                if user.is_staff:
                    _audit("login_staff_redirected_to_admin", request, actor=user.nickname)
                    return redirect("accounts:admin_login")

                # MFA gate: the account is only authenticated after the 2nd factor
                if user.mfa_required() and user.mfa_ready:
                    request.session["ht_mfa_pending"] = user.pk
                    request.session.modified = True
                    _audit("mfa_challenge", request, actor=user.nickname)
                    return redirect("accounts:mfa_challenge")

                request.session.cycle_key()
                login(request, user, backend="accounts.backends.EmailBackend")
                user.last_login_ip = client_ip(request)
                user.save(update_fields=["last_login_ip"])
                mfa.register_device_session(request, user)
                _audit("login", request, actor=user.nickname)
                messages.success(request, f"С возвращением, {user.nickname}.")
                return HttpResponseRedirect(_safe_next(request))
            _audit("login_failed", request, details=form.cleaned_data["email"][:60])
            from core.bans import register_failure
            from core.middleware import banned_response

            if register_failure(
                request, "guest-login",
                getattr(settings, "AUTH_FAIL_TEMP_BAN", 5),
                getattr(settings, "AUTH_FAIL_PERMANENT_BAN", 12),
                "Guest login brute force",
            ):
                blocked = _blocked_account_response(request)
                if blocked is not None:
                    return blocked
                return banned_response(
                    request,
                    "Слишком много неудачных попыток входа. Попробуйте позже.",
                    "Аккаунт", "через 10 минут",
                )
            messages.error(request, "Неверный email или пароль.")
    return render(request, "accounts/register.html", {"form": form, "mode": "login"})


# Logout is idempotent: an invalid/stale token must never turn into a 403,
# let alone a permanent ban. Django's own admin logout is a plain GET for the
# same reason. The POST-only method restriction is kept.
@csrf_exempt
@require_http_methods(["POST"])
def logout_view(request):
    if request.user.is_authenticated:
        _audit("logout", request, actor=request.user.nickname)
        # drop the device session record too
        from accounts.models import DeviceSession

        if request.session.session_key:
            DeviceSession.objects.filter(
                session_key=request.session.session_key, user=request.user
            ).update(revoked_at=timezone.now())
    logout(request)
    messages.info(request, "Вы вышли из аккаунта.")
    return redirect("club:home")


# -------------------------------------------------------------------- cabinet
@login_required
@never_cache
def account_view(request):
    if request.method == "POST":
        form = ProfileForm(request.POST, instance=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, "Профиль обновлён")
            return redirect("accounts:account")
    else:
        form = ProfileForm(instance=request.user)

    bookings = (
        Booking.objects.filter(guest=request.user)
        .select_related("seat")
        .order_by("-date", "-start")[:20]
    )
    return render(
        request,
        "accounts/account.html",
        {
            "form": form,
            "bookings": bookings,
            "active_count": Booking.objects.filter(
                guest=request.user, status__in=["pending", "confirmed"]
            ).count(),
            "mfa_ready": request.user.mfa_ready,
            "mfa_required": request.user.mfa_required(),
        },
    )


# ---------------------------------------------------------------- admin login
@sensitive_post_parameters("password", "totp")
@require_http_methods(["GET", "POST"])
def admin_login_view(request):
    if request.user.is_authenticated and request.user.is_staff:
        return redirect("ht_admin:dashboard")

    # One account, two doors. An administrator can sign in here with the very
    # same e-mail and password as on /account/login/ — the difference is that
    # this route additionally demands staff rights and a second factor, and
    # the ordinary route refuses to hand out a staff session. Keeping them
    # separate means a stolen customer password cannot reach the panel, while
    # the operator still has exactly one account to manage.
    from django.contrib.auth import authenticate

    _last = read_last_account(request)
    _initial = ({"email": _last["email"]}
                if _last and _last.get("scope") == "admin" and _last.get("email")
                else None)
    form = AdminLoginForm(request.POST or None, initial=_initial)
    if request.method == "POST":
        ip = client_ip(request)
        limit = int(getattr(settings, "RATE_LIMIT_ADMIN_LOGIN", 5))
        if not rate_limit(_rate_key("admin-login", request), limit, 900):
            _audit("admin_login_rate_limited", request, details=ip)
            messages.error(request, "Слишком много попыток. Подождите 15 минут.")
            return render(request, "accounts/admin_login.html", {"form": form}, status=429)

        # Credentials are checked before the form's own validation, because
        # the TOTP field is optional in the form but required once the account
        # is known to have a confirmed second factor.
        email = (request.POST.get("email") or "").strip()
        password = request.POST.get("password") or ""
        blocked = _blocked_account_response(request)
        if blocked is not None:
            return blocked
        user = authenticate(request, username=email, password=password) if email and password else None

        if user is None:
            if form.is_valid():
                _audit("admin_login_failed", request, details=email[:60])
            from core.bans import register_failure
            from core.middleware import banned_response

            if register_failure(request, "admin-login", 3, 6,
                                "Admin login brute force"):
                return banned_response(
                    request, "Слишком много неудачных попыток входа в панель.",
                    "Аккаунт", "через 15 минут",
                )
            if user is None:
                blocked = _blocked_account_response(request)
                if blocked is not None:
                    return blocked
            messages.error(request, "Неверный email или пароль.")
        elif not user.is_staff or not user.is_active:
            _audit("admin_login_denied_not_staff", request, details=email[:60])
            messages.error(request, "Доступ запрещён.")
        else:
            needs_totp = (getattr(settings, "ADMIN_REQUIRE_TOTP", False)
                          or getattr(settings, "MFA_REQUIRED_FOR_STAFF", True))
            totp = getattr(user, "totp", None)
            if needs_totp and totp and totp.confirmed:
                second_factor = request.POST.get("totp", "").strip()
                # Atomic verify + replay-counter update (row lock).
                if mfa.confirm_totp(user, second_factor):
                    pass
                elif mfa.consume_recovery_code(user, second_factor):
                    # Запасной путь: staff не пускают в обычный кабинет, поэтому
                    # коды восстановления должны работать именно здесь — иначе
                    # потеря телефона означала бы потерю доступа к панели.
                    _audit("admin_recovery_code_used", request, actor=user.nickname)
                else:
                    _audit("admin_totp_failed", request, actor=user.nickname)
                    from core.bans import register_failure
                    from core.middleware import banned_response

                    if register_failure(request, "admin-totp", 3, 6,
                                        "Admin second-factor brute force", user=user):
                        return banned_response(
                            request, "Слишком много неверных кодов подтверждения.",
                            "Аккаунт", "через 15 минут",
                        )
                    messages.error(
                        request,
                        "Неверный код. Введите код из приложения или один из "
                        "кодов восстановления.",
                    )
                    return render(request, "accounts/admin_login.html",
                                  {"form": form}, status=403)
            elif needs_totp and not user.has_passkeys:
                _audit("admin_mfa_required", request, actor=user.nickname)
                messages.error(
                    request,
                    "Для администратора требуется двухфакторная аутентификация. "
                    "Войдите в личный кабинет и включите TOTP или Passkey.",
                )
                return render(request, "accounts/admin_login.html",
                              {"form": form}, status=403)

            request.session.cycle_key()
            login(request, user, backend="accounts.backends.EmailBackend")
            user.last_login_ip = ip
            user.last_mfa_at = timezone.now()
            user.save(update_fields=["last_login_ip", "last_mfa_at"])
            mfa.register_device_session(request, user, mfa_verified=True)
            _audit("admin_login", request, actor=user.nickname)
            messages.success(request, "Доступ к панели управления открыт.")
            # Панель открывается с обзора, а не с голого списка моделей:
            # владельцу нужны цифры за день, а не таблица «что тут есть».
            nxt = request.POST.get("next") or request.GET.get("next") or ""
            admin_prefix = f"/{getattr(settings, 'ADMIN_URL_PREFIX', 'control-tower-7f3a').strip('/')}/"
            # Проверяем не только префикс, но и что URL не содержит '//' и
            # schème: startswith сам по себе пропустит '/admin//evil.example'.
            if not nxt.startswith(admin_prefix) or "//" in nxt[len(admin_prefix):]:
                nxt = reverse("ht_admin:dashboard")
            return redirect(nxt)
    return render(request, "accounts/admin_login.html", {"form": form})


@csrf_exempt
@require_http_methods(["POST"])
def admin_logout_view(request):
    if request.user.is_authenticated:
        _audit("admin_logout", request, actor=request.user.nickname)
        from accounts.models import DeviceSession

        if request.session.session_key:
            DeviceSession.objects.filter(
                session_key=request.session.session_key, user=request.user
            ).update(revoked_at=timezone.now())
    logout(request)
    messages.info(request, "Сессия администратора завершена.")
    return redirect(reverse("accounts:admin_login"))
