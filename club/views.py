"""Public site + booking views."""
from __future__ import annotations

import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.dateparse import parse_date
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from club.forms import BookingForm, ContactForm
from club.models import Booking, ContactMessage, News, Seat, Tariff
from club.utils import audit, create_booking_atomically
from core.middleware import client_ip, rate_limit, subnet_of

logger = logging.getLogger("hightab.club")

# a booking code is short and human-typed; constrain the charset before it ever
# reaches the ORM so a crafted path segment cannot become a lookup gadget
import re

_CODE_RE = re.compile(r"^[A-Z0-9-]{4,16}$")


def _zone_stats():
    total = Seat.objects.filter(is_active=True).count()
    busy = (
        Booking.objects.filter(date=timezone.localdate(), status__in=["pending", "confirmed"])
        .values("seat_id")
        .distinct()
        .count()
    )
    return total, max(total - busy, 0)


def _rate_ok(prefix: str, request, limit: int, window: int) -> bool:
    """Rate limit on both the client IP and its /24 subnet (NAT stuffing)."""
    ip = client_ip(request)
    return rate_limit(f"{prefix}:ip:{ip}", limit, window) and rate_limit(
        f"{prefix}:net:{subnet_of(ip)}", limit * 6, window
    )


def home(request):
    total, free = _zone_stats()
    return render(
        request,
        "club/home.html",
        {
            "tariffs": Tariff.objects.all(),
            "free_seats": free,
            "total_seats": total,
            "news": News.objects.filter(is_published=True)[:3],
        },
    )


def about(request):
    total, free = _zone_stats()
    return render(request, "club/about.html", {"free_seats": free, "total_seats": total})


def pcs(request):
    seats = Seat.objects.filter(is_active=True).order_by("zone", "number")
    grouped: dict[str, list[Seat]] = {}
    for seat in seats:
        grouped.setdefault(seat.get_zone_display(), []).append(seat)
    return render(request, "club/pcs.html", {"grouped": grouped, "seats": seats})


@require_http_methods(["GET", "POST"])
def booking(request):
    total, free = _zone_stats()
    initial = {}
    seat_id = request.GET.get("seat")
    if seat_id and seat_id.isdigit():
        initial["seat"] = int(seat_id)
    zone = request.GET.get("zone")
    if zone in dict(Seat.ZONE_CHOICES):
        initial["zone"] = zone

    if not request.user.is_authenticated:
        # booking requires an identity: redirect to registration, keep intent
        if request.method == "POST":
            messages.info(request, "Чтобы забронировать место, создайте карту гостя.")
            return redirect(f"/account/register/?next={request.path}")
        return render(
            request,
            "club/booking.html",
            {
                "requires_login": True,
                "tariffs": Tariff.objects.all(),
                "free_seats": free,
                "total_seats": total,
            },
        )

    active = Booking.objects.filter(
        guest=request.user, status__in=["pending", "confirmed"]
    ).count()

    form = BookingForm(request.POST or None, initial=initial or None)
    if request.method == "POST":
        if not _rate_ok("booking", request, settings.RATE_LIMIT_BOOKING, settings.RATE_LIMIT_WINDOW):
            audit("booking_rate_limited", actor=request.user.get_username(), ip=client_ip(request))
            messages.error(request, "Слишком много попыток бронирования. Подождите немного.")
            return render(
                request,
                "club/booking.html",
                {"form": form, "free_seats": free, "total_seats": total, "tariffs": Tariff.objects.all()},
                status=429,
            )
        if active >= settings.MAX_ACTIVE_BOOKINGS:
            messages.error(
                request,
                f"У вас уже {active} активных брони. Отмените одну, чтобы создать новую.",
            )
        elif form.is_valid():
            obj, error = create_booking_atomically(form, request.user)
            if error:
                form.add_error("seat", error)
                messages.error(request, error)
            else:
                audit(
                    "booking_created",
                    actor=request.user.get_username(),
                    ip=client_ip(request),
                    details=f"{obj.code} seat={obj.seat_id} {obj.date} {obj.start}-{obj.end}",
                )
                messages.success(request, f"Место забронировано. Код брони: {obj.code}")
                return redirect("club:booking_detail", code=obj.code)
        else:
            messages.error(request, "Проверьте данные бронирования.")

    return render(
        request,
        "club/booking.html",
        {
            "form": form,
            "free_seats": free,
            "total_seats": total,
            "tariffs": Tariff.objects.all(),
            "active": active,
            "max_active": settings.MAX_ACTIVE_BOOKINGS,
        },
    )


def _owned_booking(request, code):
    """
    Fetch a booking the caller is allowed to see.

    Object-level authorisation (BOLA/IDOR): the query is scoped to the caller
    *and* the code shape is validated, so a valid code belonging to somebody
    else resolves to 404 rather than leaking its existence.
    """
    if not _CODE_RE.match(code or ""):
        return None
    qs = Booking.objects.select_related("seat")
    if request.user.is_staff:
        return qs.filter(code=code).first()
    return qs.filter(Q(code=code) & Q(guest_id=request.user.pk)).first()


@login_required
def booking_detail(request, code):
    booking_obj = _owned_booking(request, code)
    if booking_obj is None:
        return render(request, "club/404.html", status=404)
    return render(request, "club/booking_detail.html", {"booking": booking_obj})


@login_required
@require_POST
def booking_cancel(request, code):
    booking_obj = _owned_booking(request, code)
    if booking_obj is None:
        return render(request, "club/404.html", status=404)
    if booking_obj.status in {"pending", "confirmed"}:
        booking_obj.status = "cancelled"
        booking_obj.save(update_fields=["status"])
        audit(
            "booking_cancelled",
            actor=request.user.get_username(),
            ip=client_ip(request),
            details=booking_obj.code,
        )
        messages.success(request, f"Бронь {booking_obj.code} отменена.")
    else:
        messages.info(request, "Эту бронь уже нельзя отменить.")
    return redirect("accounts:account")


@require_GET
def api_slots(request):
    """Return busy hour ranges for a given date — used by the booking calendar."""
    raw_date = request.GET.get("date")
    zone = request.GET.get("zone", "")
    if not _rate_ok("slots", request, 60, 60):
        return JsonResponse({"error": "rate_limited"}, status=429)

    qs = Booking.objects.filter(status__in=["pending", "confirmed"])
    if raw_date:
        # parse instead of passing the raw string into the ORM: an invalid date
        # must be a 400, not a database error that reveals column types
        parsed = parse_date(raw_date)
        if parsed is None:
            return JsonResponse({"error": "bad_date"}, status=400)
        qs = qs.filter(date=parsed)
    if zone in dict(Seat.ZONE_CHOICES):
        qs = qs.filter(zone=zone)
    payload = [
        {"seat": b.seat_id, "start": b.start.strftime("%H:%M"), "end": b.end.strftime("%H:%M")}
        for b in qs.only("seat_id", "start", "end")
    ]
    seats = list(Seat.objects.filter(is_active=True).values("id", "number", "zone"))
    return JsonResponse({"busy": payload, "seats": seats})


@require_http_methods(["GET", "POST"])
def contacts(request):
    form = ContactForm(request.POST or None)
    if request.method == "POST":
        from core.bans import honeypot_hit
        from core.middleware import banned_response

        if honeypot_hit(request):
            return banned_response(request)
        if not _rate_ok("contact", request, settings.RATE_LIMIT_CONTACT, 900):
            audit("contact_rate_limited", ip=client_ip(request))
            messages.error(request, "Слишком много сообщений. Попробуйте через 15 минут.")
            return render(request, "club/contacts.html", {"form": form}, status=429)
        if form.is_valid():
            # explicit field allowlist — never ``**cleaned_data`` (mass assignment)
            ContactMessage.objects.create(
                name=form.cleaned_data["name"],
                contact=form.cleaned_data["contact"],
                topic=form.cleaned_data["topic"],
                message=form.cleaned_data["message"],
            )
            audit("contact_received", ip=client_ip(request), details=form.cleaned_data["topic"])
            messages.success(request, "Сообщение отправлено. Ответим в течение рабочего дня.")
            return redirect("club:contacts")
        messages.error(request, "Проверьте поля формы.")
    return render(request, "club/contacts.html", {"form": form})


def news_list(request):
    return render(request, "club/news.html", {"news": News.objects.filter(is_published=True)})


def security_policy(request):
    """
    Политика безопасности для людей и сканеров (RFC 9116 `Policy:`).

    Рассказываем, куда сообщать об уязвимости и чего ожидать по срокам.
    Контакт берём из настроек, чтобы страница и security.txt не расходились.
    """
    from django.conf import settings

    return render(request, "club/security_policy.html", {
        "contact": getattr(settings, "SECURITY_CONTACT", "") or "mailto:security@example.com",
    })


def not_found(request, exception=None):
    return render(request, "club/404.html", status=404)


def server_error(request):
    return render(request, "club/500.html", status=500)
