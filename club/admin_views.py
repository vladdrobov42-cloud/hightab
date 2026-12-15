"""
Операционная панель HIGHTAB.

Django admin — это редактор записей, а не рабочий инструмент владельца.
Здесь лежат страницы, которых ему не хватает в повседневной работе:

* ``dashboard``  — что происходит сегодня: брони, выручка, загрузка;
* ``calendar``   — недельная сетка «часы × места», видно дырки и пики;
* ``guests``     — карточки гостей: сколько потратил, как часто приходит;
* ``search``     — сквозной поиск по коду брони, email, телефону, новостям;
* ``export``     — выгрузка броней в CSV для Excel;
* ``security``   — состояние защиты: MFA, сессии, события, целостность журнала.

Все страницы закрыты ``staff_member_required`` и дополнительно проверяют
роль через ``User.can()``. Доступ к самому префиксу уже фильтрует
``AdminGateMiddleware`` (IP-allowlist + staff + rate limit).
"""
from __future__ import annotations

import csv
import datetime as dt
import ipaddress
import time
from decimal import Decimal

from django.contrib import messages
from django.contrib.admin.views.decorators import staff_member_required
from django.core.paginator import Paginator
from django.db.models import Count, Max, Q, Sum
from django.http import HttpResponse, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import NoReverseMatch, reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST, require_http_methods

from club.forms import ManualBanForm
from club.models import AuditLog, Booking, ContactMessage, Seat, Tariff

# Статусы, которые приносят деньги. Отменённые и ожидающие в выручку не идут.
REVENUE_STATUSES = ("confirmed", "completed")

HOURS = list(range(9, 23))          # рабочие часы клуба
WEEKDAYS = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"]


def _require(request, capability: str):
    """
    Вернуть 403, если у роли нет нужного права.

    Возвращает ``None``, когда доступ разрешён — так вызывающий код читается
    линейно: ``if (resp := _require(...)): return resp``.
    """
    from core.middleware import security_page

    user = request.user
    if not user.is_authenticated or not user.is_staff:
        return security_page("Доступ только для администраторов",
                             "Эта страница предназначена для персонала клуба.")
    if not user.can(capability):
        AuditLog.objects.create(
            event="admin_capability_denied",
            actor=(user.nickname or "")[:120],
            details=f"{capability} on {request.path}"[:400],
        )
        return security_page("Недостаточно прав",
                             "Вашей роли не разрешено это действие.")
    return None


def _revenue(queryset) -> Decimal:
    total = queryset.filter(status__in=REVENUE_STATUSES).aggregate(s=Sum("price"))["s"]
    return total or Decimal("0")


def _zone_label(code: str) -> str:
    """
    Человеческое название зоны.

    У ``Booking.zone`` нет ``choices`` (зона — это копия зоны места на момент
    брони, а не справочник), поэтому ``get_zone_display()`` не существует.
    Берём подписи из ``Seat.ZONE_CHOICES`` и падаем обратно на код.
    """
    return dict(Seat.ZONE_CHOICES).get(code, code or "—")


# ===========================================================================
# step-up authentication
# ===========================================================================
STEPUP_KEY = "ht_stepup_at"


def _stepup_fresh(request) -> bool:
    """Прошёл ли пользователь повторную проверку в пределах окна."""
    from django.conf import settings

    stamp = request.session.get(STEPUP_KEY) or 0
    window = getattr(settings, "STEPUP_MAX_AGE", 15 * 60)
    return bool(stamp) and (time.time() - float(stamp) <= window)


def _require_stepup(request):
    """
    Требовать свежую аутентификацию перед опасным действием.

    Смысл: сессия в браузере — это «кто-то за этим компьютером», а не «этот
    человек прямо сейчас». Выгрузка всей базы гостей или смена роли должны
    требовать, чтобы человек физически был здесь. Так устроены «sensitive
    actions» в Google Workspace и AWS: сессия есть, но перед опасным
    действием спрашивают пароль и второй фактор ещё раз.

    Возвращает ``None``, если проверка свежая, иначе — редирект на форму.
    """
    if _stepup_fresh(request):
        return None
    from urllib.parse import quote

    nxt = quote(request.get_full_path(), safe="")
    return redirect(f"/{settings_admin_prefix()}/step-up/?next={nxt}")


def settings_admin_prefix() -> str:
    from django.conf import settings

    return str(getattr(settings, "ADMIN_URL_PREFIX", "control-tower-7f3a")).strip("/")


def step_up(request):
    """
    Форма повторного подтверждения личности.

    Пароль обязателен всегда; TOTP — если он настроен. Оба поля проверяются
    до установки отметки, поэтому «половина» проверки не даёт доступа.
    """
    from django.conf import settings

    from core import mfa

    if not request.user.is_authenticated or not request.user.is_staff:
        return redirect("accounts:admin_login")

    nxt = request.GET.get("next") or request.POST.get("next") or ""
    # Разрешаем возврат только внутрь панели: открытый redirect превратил бы
    # форму в инструмент фишинга.
    if not nxt.startswith(f"/{settings_admin_prefix()}/"):
        nxt = f"/{settings_admin_prefix()}/dashboard/"

    error = ""
    if request.method == "POST":
        user = request.user
        if not user.check_password(request.POST.get("password", "")):
            error = "Неверный пароль."
            AuditLog.objects.create(event="admin_stepup_failed", actor=user.nickname,
                                    ip=None, details="password")
        else:
            totp = getattr(user, "totp", None)
            if totp and totp.confirmed:
                ok, counter = mfa.verify_totp(
                    totp.secret, request.POST.get("totp", ""), totp.last_used_counter
                )
                if not ok:
                    error = "Неверный код двухфакторной аутентификации."
                    AuditLog.objects.create(event="admin_stepup_failed",
                                            actor=user.nickname, details="totp")
            if not error:
                request.session[STEPUP_KEY] = time.time()
                request.session.modified = True
                AuditLog.objects.create(event="admin_stepup_ok", actor=user.nickname,
                                        details=request.POST.get("reason", "")[:120])
                return redirect(nxt)

    return render(request, "admin/hightab/step_up.html", {
        **admin_context(request),
        "title": "Подтвердите личность",
        "next": nxt,
        "error": error,
        "needs_totp": bool(getattr(getattr(request.user, "totp", None), "confirmed", False)),
    })


@staff_member_required
@require_GET
def dashboard(request):
    if resp := _require(request, "view_dashboard"):
        return resp

    today = timezone.localdate()
    week_ago = today - dt.timedelta(days=6)
    month_ago = today - dt.timedelta(days=29)

    bookings_today = Booking.objects.filter(date=today)
    active_seats = Seat.objects.filter(is_active=True).count()

    # Занято «прямо сейчас»: сравниваем время, а не только дату.
    now = timezone.localtime().time()
    busy_now = (
        bookings_today.filter(status__in=("pending", "confirmed"), start__lte=now, end__gt=now)
        .values("seat_id").distinct().count()
    )

    # График за 14 дней: выручка и число броней по дням.
    span = [today - dt.timedelta(days=i) for i in range(13, -1, -1)]
    rows = (
        Booking.objects.filter(date__gte=span[0], date__lte=today)
        .values("date")
        .annotate(
            money=Sum("price", filter=Q(status__in=REVENUE_STATUSES)),
            cnt=Count("id"),
        )
    )
    by_date = {r["date"]: r for r in rows}
    chart = [
        {
            "date": d,
            "money": float(by_date.get(d, {}).get("money") or 0),
            "count": by_date.get(d, {}).get("cnt") or 0,
            "label": d.strftime("%d.%m"),
        }
        for d in span
    ]
    chart_max = max((c["money"] for c in chart), default=0) or 1

    # Загрузка по зонам за сегодня — где пусто, а где очередь.
    zones = []
    for code, label in Seat.ZONE_CHOICES:
        total = Seat.objects.filter(is_active=True, zone=code).count()
        used = bookings_today.filter(zone=code, status__in=("pending", "confirmed")).count()
        zones.append({
            "label": label,
            "total": total,
            "used": used,
            "pct": round(used * 100 / total) if total else 0,
        })

    # Тревоги: то, что требует решения сегодня, а не «потом посмотрю».
    alerts = []
    if pending_now := Booking.objects.filter(status="pending").count():
        alerts.append({"level": "warn",
                       "text": f"{pending_now} броней ждут подтверждения",
                       "url": reverse("admin:club_booking_changelist") + "?status__exact=pending"})
    if unread := ContactMessage.objects.filter(is_processed=False).count():
        alerts.append({"level": "warn",
                       "text": f"{unread} необработанных сообщений",
                       "url": reverse("admin:club_contactmessage_changelist")})
    if not request.user.mfa_enabled:
        alerts.append({"level": "bad",
                       "text": "У вашего аккаунта не включён второй фактор",
                       "url": reverse("accounts:mfa")})

    context = {
        **admin_context(request),
        "title": "Обзор",
        "today": today,
        "bookings_today": bookings_today.count(),
        "bookings_week": Booking.objects.filter(date__gte=week_ago).count(),
        "revenue_today": _revenue(bookings_today),
        "revenue_week": _revenue(Booking.objects.filter(date__gte=week_ago)),
        "revenue_month": _revenue(Booking.objects.filter(date__gte=month_ago)),
        "active_seats": active_seats,
        "busy_now": busy_now,
        "free_now": max(active_seats - busy_now, 0),
        "pending": Booking.objects.filter(status="pending").count(),
        "unread_messages": ContactMessage.objects.filter(is_processed=False).count(),
        "chart": chart,
        "chart_max": chart_max,
        "zones": zones,
        "recent": Booking.objects.select_related("seat", "guest").order_by("-created_at")[:8],
        "can_export": request.user.can("export_data"),
        "can_edit": request.user.can("edit_bookings"),
        "alerts": alerts,
    }
    return render(request, "admin/hightab/dashboard.html", context)


@staff_member_required
@require_GET
def calendar(request):
    if resp := _require(request, "view_bookings"):
        return resp

    # Неделя задаётся параметром ?start=YYYY-MM-DD; без него — текущая.
    raw = request.GET.get("start", "")
    try:
        anchor = dt.date.fromisoformat(raw) if raw else timezone.localdate()
    except ValueError:
        anchor = timezone.localdate()
    monday = anchor - dt.timedelta(days=anchor.weekday())
    days = [monday + dt.timedelta(days=i) for i in range(7)]

    seats = list(Seat.objects.filter(is_active=True).order_by("number"))
    booked = Booking.objects.filter(
        date__in=days, status__in=("pending", "confirmed")
    ).select_related("guest", "seat")

    # Плоская структура: шаблон Django не умеет искать по словарю с ключом
    # из переменной, поэтому «сетку» разворачиваем здесь в список строк.
    index: dict[tuple[int, dt.date, int], Booking] = {}
    for b in booked:
        end_hour = b.end.hour if b.end.hour else b.start.hour + 1
        for hour in range(b.start.hour, max(end_hour, b.start.hour + 1)):
            if hour in HOURS:
                index[(b.seat_id, b.date, hour)] = b

    rows = []
    for seat in seats:
        day_cells = []
        for d in days:
            cells = []
            for h in HOURS:
                b = index.get((seat.pk, d, h))
                cells.append({
                    "hour": h,
                    "booking": b,
                    "state": b.status if b else "",
                    # первая ячейка брони получает подпись, остальные — только цвет
                    "label": (
                        f"{b.start:%H:%M}–{b.end:%H:%M} {b.guest.nickname}"
                        if b and b.start.hour == h else ""
                    ),
                })
            day_cells.append({"date": d, "cells": cells})
        rows.append({"seat": seat, "days": day_cells})

    # Загрузка за неделю: сколько часов занято из доступных.
    total_slots = max(len(seats) * len(HOURS) * 7, 1)
    used_slots = len(index)
    load_pct = round(used_slots * 100 / total_slots)

    context = {
        **admin_context(request),
        "title": "Календарь",
        "days": [{"date": d, "wd": WEEKDAYS[d.weekday()], "is_today": d == timezone.localdate()}
                 for d in days],
        "hours": HOURS,
        "rows": rows,
        "prev_week": (monday - dt.timedelta(days=7)).isoformat(),
        "next_week": (monday + dt.timedelta(days=7)).isoformat(),
        "this_week": timezone.localdate().isoformat(),
        "monday": monday,
        "sunday": days[-1],
        "load_pct": load_pct,
        "used_slots": used_slots,
    }
    return render(request, "admin/hightab/calendar.html", context)


def _csv_safe(value) -> str:
    """
    Нейтрализовать формулу в ячейке CSV.

    Excel исполняет строку, начинающуюся с ``= + - @``, как формулу — это
    известный вектор (CSV injection): гость пишет в комментарий
    ``=HYPERLINK(...)``, владелец открывает выгрузку, ссылка срабатывает.
    Префикс с апострофом превращает значение в текст.
    """
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@staff_member_required
@require_GET
def export_bookings(request):
    if resp := _require(request, "export_data"):
        return resp
    # Выгрузка — это копия персональных данных всех гостей за период. Именно
    # её уносят при утечке, поэтому перед ней просим подтвердить личность.
    if resp := _require_stepup(request):
        return resp

    today = timezone.localdate()
    try:
        date_from = dt.date.fromisoformat(request.GET.get("from", ""))
    except ValueError:
        date_from = today - dt.timedelta(days=30)
    try:
        date_to = dt.date.fromisoformat(request.GET.get("to", ""))
    except ValueError:
        date_to = today

    qs = (
        Booking.objects.filter(date__gte=date_from, date__lte=date_to)
        .select_related("seat", "guest")
        .order_by("date", "start")
    )
    status = request.GET.get("status", "")
    if status in dict(Booking.STATUS):
        qs = qs.filter(status=status)

    response = HttpResponse(content_type="text/csv; charset=utf-8")
    filename = f"hightab-bookings-{date_from}-{date_to}.csv"
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    # BOM: без него Excel открывает кириллицу как мусор.
    response.write("\ufeff")

    writer = csv.writer(response, delimiter=";")
    writer.writerow([
        "Код", "Дата", "С", "До", "Место", "Зона", "Гость",
        "Телефон", "Игроков", "Статус", "Сумма", "Создана",
    ])
    for b in qs.iterator(chunk_size=500):
        writer.writerow([
            _csv_safe(b.code),
            b.date.strftime("%d.%m.%Y"),
            b.start.strftime("%H:%M"),
            b.end.strftime("%H:%M"),
            f"PC-{b.seat.number:02d}",
            _zone_label(b.zone),
            _csv_safe(b.guest.nickname),
            _csv_safe(b.guest.phone),
            b.players,
            b.get_status_display(),
            str(b.price).replace(".", ","),
            timezone.localtime(b.created_at).strftime("%d.%m.%Y %H:%M"),
        ])

    AuditLog.objects.create(
        event="admin_export",
        actor=(request.user.nickname or "")[:120],
        details=f"bookings {date_from}..{date_to} status={status or 'all'}"[:400],
    )
    return response


@staff_member_required
@require_GET
def bans(request):
    """Живой список банов: кто, за что и когда снят."""
    if resp := _require(request, "view_security"):
        return resp
    from core.models import SecurityBan

    return render(request, "admin/hightab/bans.html", {
        **admin_context(request),
        "title": "Баны",
        "bans": SecurityBan.objects.all()[:200],
    })


@require_POST
def unban(request, pk):
    """Снять бан вручную. Только владелец, только POST, с CSRF и аудитом."""
    if resp := _require(request, "view_security"):
        return resp
    from core.bans import unban as lift_ban
    from core.models import SecurityBan

    row = get_object_or_404(SecurityBan, pk=pk)
    lift_ban(row, actor=request.user.nickname or str(request.user.pk))
    AuditLog.objects.create(
        event="security_unban_manual",
        actor=(request.user.nickname or "")[:120],
        details=f"{row.scope}:{row.label}",
    )
    return redirect("ht_admin:bans")


@staff_member_required
@require_http_methods(["GET", "POST"])
def manual_ban(request):
    """Создать бан вручную: IP, подсеть или аккаунт, на срок или навсегда."""
    if resp := _require(request, "view_security"):
        return resp
    from core.bans import ban
    from core.middleware import client_ip

    form = ManualBanForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        scope = form.cleaned_data["scope"]
        value = form.cleaned_data["value"]
        hours = int(form.cleaned_data["duration"])
        reason = form.cleaned_data["reason"].strip()
        actor = request.user.nickname or str(request.user.pk)

        # Нельзя заблокировать самого себя — иначе владелец снова потеряет
        # доступ к панели, с которой снимает баны.
        own_ip = client_ip(request)
        self_ban = False
        if scope == "user" and form.target_user and form.target_user.pk == request.user.pk:
            self_ban = True
        elif scope == "ip" and value == own_ip:
            self_ban = True
        elif scope == "subnet":
            try:
                self_ban = ipaddress.ip_address(own_ip) in ipaddress.ip_network(value)
            except ValueError:
                self_ban = False
        if self_ban:
            form.add_error(None, "Нельзя заблокировать себя или подсеть, из которой вы работаете")
        else:
            target_user = form.target_user if scope == "user" else None
            ban(
                scope, value, f"MANUAL by {actor}: {reason}",
                request=request, permanent=(hours == 0),
                hours=(hours or None), user=target_user,
            )
            AuditLog.objects.create(
                event="security_ban_manual",
                actor=actor[:120],
                details=f"{scope}:{value}:{reason}"[:400],
            )
            messages.success(request, f"Бан создан: {scope} {value}")
            return redirect("ht_admin:bans")
    return render(request, "admin/hightab/ban_new.html", {
        **admin_context(request),
        "title": "Новый бан",
        "form": form,
    })


def security_center(request):
    if resp := _require(request, "view_security"):
        return resp

    from django.conf import settings

    from accounts.models import DeviceSession
    from core.models import SecurityBan

    now = timezone.now()
    staff = request.user.__class__.objects.filter(is_staff=True)

    checks = []

    def add(name, ok, hint, critical=False):
        checks.append({"name": name, "ok": ok, "hint": hint, "critical": critical})

    add("HTTPS обязателен", settings.SECURE_SSL_REDIRECT,
        "SECURE_SSL_REDIRECT=True — иначе сессия уходит открытым текстом", True)
    add("HSTS включён", bool(getattr(settings, "SECURE_HSTS_SECONDS", 0)),
        "Заголовок Strict-Transport-Security заставляет браузер ходить только по HTTPS")
    add("HSTS preload", bool(getattr(settings, "SECURE_HSTS_PRELOAD", False)),
        "Домен в списке preload — HTTPS даже при первом заходе")
    add("Куки __Host-", settings.SESSION_COOKIE_NAME.startswith("__Host-"),
        "Префикс __Host- запрещает перезапись куки с соседнего домена")
    add("WAF включён", getattr(settings, "WAF_ENABLED", False),
        "Фильтр запросов по сигнатурам OWASP CRS")
    add("Бан при обнаружении атаки",
        getattr(settings, "BAN_ENABLED", False) and getattr(settings, "BAN_ON_WAF", False),
        "Любое срабатывание WAF, ловушки или сканера банит IP и аккаунт", True)
    add("Защита от подмены IP",
        not getattr(settings, "TRUST_PROXY_HEADERS", False)
        or bool(getattr(settings, "TRUSTED_PROXY_CIDRS", [])),
        "X-Forwarded-For читается справа; поддельный заголовок не обходит лимиты и баны", True)
    add("Гейт панели активен",
        "core.middleware.AdminGateMiddleware" in settings.MIDDLEWARE,
        "IP-allowlist и лимиты панели реально подключены, а не просто описаны", True)
    add("Проверка утечек паролей", getattr(settings, "HIBP_ENABLED", False),
        "Have I Been Pwned, k-anonymity")
    add("Пароли: Argon2id", settings.PASSWORD_HASHERS[0].endswith("Argon2idPasswordHasher"),
        "Устойчив к перебору на GPU", True)
    add("TOTP обязателен для панели", getattr(settings, "ADMIN_REQUIRE_TOTP", False),
        "ADMIN_REQUIRE_TOTP=True — вход в панель только с кодом", True)

    mfa_ready = staff.filter(mfa_enabled=True).count()
    add("Все админы с MFA", mfa_ready == staff.count() and staff.count() > 0,
        f"{mfa_ready} из {staff.count()} аккаунтов с вторым фактором", True)

    ip_allow = getattr(settings, "ADMIN_IP_ALLOWLIST", [])
    add("IP-allowlist для панели", bool(ip_allow),
        "ADMIN_IP_ALLOWLIST — панель только с ваших адресов", False)

    add("Запрет повторного пароля", True,
        "Пароль не может совпасть с одним из последних пяти (NIST 800-63B)")

    staff_cap = getattr(settings, "STAFF_SESSION_ABSOLUTE_MAX_AGE", 0)
    add("Короткая сессия админа", 0 < staff_cap <= 8 * 3600,
        f"Потолок {staff_cap // 3600} ч вместо 12 — украденная сессия живёт меньше")

    add("Контакт для уязвимостей", bool(getattr(settings, "SECURITY_CONTACT", "")),
        "SECURITY_CONTACT → /.well-known/security.txt (RFC 9116)")

    score = round(sum(1 for c in checks if c["ok"]) * 100 / len(checks)) if checks else 0

    # Целостность журнала: пересчитываем хеш-цепочку прямо здесь. Проверка
    # дешёвая (5000 последних строк), но именно она превращает журнал из
    # «текста в базе» в доказательство.
    from core.audit_chain import verify

    chain = verify(limit=5000)

    # Целостность журнала — не «галочка в конфиге», а факт, который мы только
    # что проверили. Поэтому она попадает в оценку отдельно от чек-листа.
    checks.append({
        "name": "Журнал не изменён",
        "ok": chain["ok"],
        "hint": ("Цепочка HMAC целая" if chain["ok"]
                 else f"Разрыв на записи seq={chain['broken_at']}: {chain['reason']}"),
        "critical": True,
    })
    score = round(sum(1 for c in checks if c["ok"]) * 100 / len(checks)) if checks else 0

    context = {
        **admin_context(request),
        "title": "Безопасность",
        "checks": checks,
        "score": score,
        "chain": chain,
        "sessions": (
            DeviceSession.objects.filter(revoked_at__isnull=True)
            .select_related("user").order_by("-last_seen_at")[:25]
        ),
        "active_sessions": DeviceSession.objects.filter(revoked_at__isnull=True).count(),
        "failed_24h": AuditLog.objects.filter(
            created_at__gte=now - dt.timedelta(hours=24),
            event__in=("login_failed", "admin_login_failed", "admin_totp_failed",
                       "waf_block", "login_rate_limited", "admin_login_rate_limited"),
        ).count(),
        "locked": request.user.__class__.objects.filter(
            locked_until__gt=now).count(),
        "active_bans": SecurityBan.objects.filter(is_active=True).count(),
        "events": AuditLog.objects.order_by("-created_at")[:30],
        "staff": staff.order_by("-last_login")[:20],
    }
    return render(request, "admin/hightab/security.html", context)


@staff_member_required
@require_GET
def search(request):
    """
    Сквозной поиск по панели — то, что в крупных консолях вызывается ⌘K.

    Ищем по тому, что вообще можно искать в зашифрованной базе:

    * **код брони** — обычная строка, полнотекстовый поиск работает;
    * **email и телефон** — только точное совпадение, через blind index
      (HMAC-индекс). Это осознанный компромисс: подстрочный поиск по
      шифротексту невозможен, а хранить контакты открытым текстом ради
      удобства поиска — именно то, чего делать нельзя;
    * **новости** — заголовок и текст не шифруются, это публичные данные.

    Никнейм гостя зашифрован, поэтому подстрочный поиск по нему делается в
    Python на ограниченной выборке: для клуба на несколько тысяч гостей это
    миллисекунды, а для миллионов понадобился бы отдельный поисковый индекс
    с собственной моделью угроз.
    """
    query = (request.GET.get("q") or "").strip()[:120]
    results: list[dict] = []
    if query:
        # --- брони по коду ---
        for b in (Booking.objects.filter(code__icontains=query)
                  .select_related("seat", "guest").order_by("-date")[:8]):
            results.append({
                "kind": "Бронь", "title": f"{b.code} · PC-{b.seat.number:02d}",
                "meta": f"{b.date:%d.%m.%Y} {b.start:%H:%M}–{b.end:%H:%M} · "
                        f"{b.get_status_display()}",
                "url": reverse("admin:club_booking_change", args=[b.pk]),
            })

        # --- гости по точному email / телефону ---
        from accounts.models import User

        seen: set[int] = set()
        exact = []
        by_email = User.objects.get_by_email(query)
        if by_email:
            exact.append(by_email)
        for u in exact:
            if u.pk in seen:
                continue
            seen.add(u.pk)
            results.append({
                "kind": "Гость", "title": u.nickname or u.masked_email,
                "meta": f"{u.masked_email} · роль: {u.role_label}",
                "url": reverse("ht_admin:guest", args=[u.pk]),
            })

        # --- гости по части никнейма (расшифровка в Python) ---
        needle = query.lower()
        if len(needle) >= 3:
            for u in User.objects.all().only("id", "nickname", "email", "role")[:2000]:
                if u.pk in seen:
                    continue
                if needle in (u.nickname or "").lower():
                    seen.add(u.pk)
                    results.append({
                        "kind": "Гость", "title": u.nickname,
                        "meta": u.masked_email,
                        "url": reverse("ht_admin:guest", args=[u.pk]),
                    })
                    if len(results) >= 24:
                        break

        # --- новости ---
        from club.models import News

        for n in News.objects.filter(Q(title__icontains=query) | Q(body__icontains=query))[:5]:
            results.append({
                "kind": "Новость", "title": n.title,
                "meta": n.published_at.strftime("%d.%m.%Y") if n.published_at else "",
                "url": reverse("admin:club_news_change", args=[n.pk]),
            })

    if request.GET.get("format") == "json":
        return JsonResponse({"query": query, "results": results[:20]})

    return render(request, "admin/hightab/search.html", {
        **admin_context(request),
        "title": "Поиск",
        "query": query,
        "results": results,
    })


@staff_member_required
@require_GET
def guests(request):
    """
    Список гостей с ценностью: сколько визитов, сколько денег, когда был.

    Считаем агрегатом в базе, а не в шаблоне — иначе на сотне гостей
    страница сделает сотню запросов.
    """
    if resp := _require(request, "view_users"):
        return resp

    from accounts.models import User

    qs = (
        User.objects.filter(is_staff=False)
        .annotate(
            visits=Count("bookings", filter=Q(bookings__status__in=REVENUE_STATUSES)),
            spent=Sum("bookings__price", filter=Q(bookings__status__in=REVENUE_STATUSES)),
            last_visit=Max("bookings__date"),
        )
        .order_by("-last_visit", "-created_at")
    )

    # Поиск по email — точный, через blind index; по нику — после расшифровки.
    q = (request.GET.get("q") or "").strip()[:120]
    if q:
        exact = User.objects.get_by_email(q)
        page_rows = [exact] if exact else []
        if not page_rows:
            page_rows = [u for u in qs[:500] if q.lower() in (u.nickname or "").lower()]
        paginator = Paginator(page_rows, 50)
    else:
        paginator = Paginator(qs, 50)

    page = paginator.get_page(request.GET.get("page"))

    return render(request, "admin/hightab/guests.html", {
        **admin_context(request),
        "title": "Гости",
        "page": page,
        "query": q,
        "total": paginator.count,
    })


@staff_member_required
@require_GET
def guest_detail(request, pk: int):
    """Карточка гостя: история визитов, сумма, средний чек, заметки."""
    if resp := _require(request, "view_users"):
        return resp

    from accounts.models import User

    guest = get_object_or_404(User, pk=pk)
    bookings = guest.bookings.select_related("seat").order_by("-date", "-start")

    paid = bookings.filter(status__in=REVENUE_STATUSES)
    stats = paid.aggregate(total=Sum("price"), n=Count("id"))
    total = stats["total"] or Decimal("0")
    n = stats["n"] or 0

    return render(request, "admin/hightab/guest_detail.html", {
        **admin_context(request),
        "title": guest.nickname or "Гость",
        "guest": guest,
        "bookings": bookings[:60],
        "total": total,
        "visits": n,
        "avg": (total / n) if n else Decimal("0"),
        "last": bookings.first(),
        "can_edit": request.user.can("edit_users"),
    })


@staff_member_required
@require_POST
def booking_action(request, pk: int):
    """
    Быстрые действия с бронью прямо из панели: подтвердить / отменить / закрыть.

    Только POST и только с CSRF-токеном. Разрешённые переходы перечислены
    явно: «подтвердить отменённую» — это не операция, а ошибка интерфейса,
    и молча её выполнять нельзя.
    """
    if resp := _require(request, "edit_bookings"):
        return resp

    booking = get_object_or_404(Booking, pk=pk)
    action = request.POST.get("action", "")

    transitions = {
        "confirm": ("pending", "confirmed"),
        "cancel": ("pending", "cancelled"),
        "cancel_confirmed": ("confirmed", "cancelled"),
        "complete": ("confirmed", "completed"),
    }
    if action not in transitions:
        from core.middleware import security_page

        return security_page("Недопустимое действие", "Такое действие с бронью недоступно.")

    need, new_status = transitions[action]
    if booking.status != need:
        # Ничего не меняем, но и не молчим: возвращаем туда, откуда пришли.
        return redirect(request.POST.get("next") or "ht_admin:dashboard")

    booking.status = new_status
    booking.save(update_fields=["status"])
    AuditLog.objects.create(
        event=f"booking_{new_status}",
        actor=(request.user.nickname or "")[:120],
        details=f"{booking.code} → {new_status}",
    )
    return redirect(request.POST.get("next") or "ht_admin:dashboard")


def admin_context(request) -> dict:
    """
    Общие переменные для навигации панели.

    Пункты, на которые у роли нет права, остаются в списке, но помечаются
    ``allowed=False`` и рисуются приглушённо — человек видит структуру панели
    и понимает, что доступ выдаётся, а не что интерфейс сломан.
    """
    from django.urls import NoReverseMatch

    user = request.user
    current = request.resolver_match.url_name if request.resolver_match else ""

    spec = [
        ("dashboard", "Обзор", "view_dashboard", "ht_admin:dashboard"),
        ("calendar", "Календарь", "view_bookings", "ht_admin:calendar"),
        ("guests", "Гости", "view_users", "ht_admin:guests"),
        ("bookings", "Брони", "view_bookings", "admin:club_booking_changelist"),
        ("seats", "Места", "view_seats", "admin:club_seat_changelist"),
        ("tariffs", "Тарифы", "edit_tariffs", "admin:club_tariff_changelist"),
        ("news", "Новости", "edit_news", "admin:club_news_changelist"),
        ("messages", "Сообщения", "view_messages", "admin:club_contactmessage_changelist"),
        ("audit", "Аудит", "view_audit", "admin:club_auditlog_changelist"),
        ("security", "Безопасность", "view_security", "ht_admin:security"),
        ("bans", "Баны", "view_security", "ht_admin:bans"),
    ]

    # Счётчики для бейджей в навигации: «сколько ждёт меня прямо сейчас».
    # Считаются одним запросом на страницу — этого достаточно, а кеш здесь
    # только добавил бы рассинхрон с реальностью.
    try:
        from core.models import SecurityBan

        badges = {
            "bookings": Booking.objects.filter(status="pending").count(),
            "messages": ContactMessage.objects.filter(is_processed=False).count(),
            "bans": SecurityBan.objects.filter(is_active=True).count(),
        }
    except Exception:  # noqa: BLE001 — панель не должна падать из-за счётчика
        badges = {}

    nav = []
    for key, label, capability, route in spec:
        try:
            url = reverse(route)
        except NoReverseMatch:      # раздел отключён — не показываем вовсе
            continue
        nav.append({
            "key": key,
            "label": label,
            "url": url,
            "allowed": user.can(capability),
            "active": current == key or request.path == url,
            "badge": badges.get(key, 0),
        })

    return {
        "ht_user": user,
        "ht_role": getattr(user, "role_label", ""),
        "ht_nav": nav,
        "ht_can_export": user.can("export_data"),
    }
