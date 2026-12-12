import logging
import secrets
import string

from django.db import transaction

logger = logging.getLogger("hightab.club")

ALPHABET = string.ascii_uppercase.replace("O", "").replace("I", "") + "23456789"


def generate_booking_code(length: int = 6) -> str:
    """Cryptographically random, human-friendly booking code."""
    from club.models import Booking

    for _ in range(20):
        code = "HT-" + "".join(secrets.choice(ALPHABET) for _ in range(length))
        if not Booking.objects.filter(code=code).exists():
            return code
    raise RuntimeError("Не удалось сгенерировать уникальный код")


def audit(event: str, *, actor: str = "", ip: str | None = None, details: str = "") -> None:
    """Append an entry to the immutable security log (never raises)."""
    from club.models import AuditLog

    try:
        AuditLog.objects.create(event=event[:48], actor=(actor or "")[:128], ip=ip, details=details)
    except Exception as exc:  # noqa: BLE001 - auditing must never break the request
        logger.warning("audit write failed for %s: %s", event, exc)


def create_booking_atomically(form, guest):
    """
    Persist a booking inside a serialised transaction.

    The overlap check in ``BookingForm.clean`` runs before the row exists, so
    two concurrent submissions for the same seat/hour can both pass validation
    and then both insert — a classic TOCTOU race. Re-checking here with the
    seat row locked (``SELECT … FOR UPDATE``) makes the second transaction wait,
    see the first booking, and fail cleanly instead of double-booking.

    Returns ``(booking, error)`` where exactly one of the two is ``None``.
    """
    from club.models import Booking, Seat

    seat = form.cleaned_data["seat"]
    date = form.cleaned_data["date"]
    start = form.cleaned_data["start"]
    end = form.cleaned_data["end"]

    with transaction.atomic():
        # lock the seat row so concurrent bookings for it serialise
        Seat.objects.select_for_update().filter(pk=seat.pk).first()
        clash = (
            Booking.objects.filter(seat_id=seat.pk, date=date)
            .exclude(status="cancelled")
            .filter(start__lt=end, end__gt=start)
        )
        if clash.exists():
            return None, "Это место только что заняли — выберите другое время"
        booking = form.save(guest=guest)
        # the unique constraint on ``code`` is the final safety net
        booking.save()
    return booking, None
