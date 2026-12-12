"""Seed reference data: seats, tariffs, demo news.

Idempotent — safe to run on every container start.
The first admin account is created from environment variables only:

    ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_NICKNAME

If ADMIN_EMAIL/ADMIN_PASSWORD are not set, no admin is created (never a
hard-coded default password).
"""
import os
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from accounts.models import User
from club.models import News, Seat, Tariff

SEATS = [
    # (number, zone, cpu, gpu, monitor)
    *[(n, "standard", "i7-13700F", "RTX 4070", '27" 240Hz') for n in range(1, 45)],
    *[(n, "tournament", "i9-14900K", "RTX 4080", '24.5" 360Hz') for n in range(45, 57)],
    *[(n, "vip", "i9-14900K", "RTX 4080", '27" 360Hz') for n in range(57, 61)],
    *[(n, "console", "—", "PS5 Slim", '65" 4K 120Hz') for n in range(61, 65)],
]

TARIFFS = [
    {
        "code": "standard",
        "name": "Standard",
        "price_per_hour": 8,
        "description": "Основной зал. Тишина, фокус и стабильные 240 кадров.",
        "features": ["i7-13700F + RTX 4070", '27" 240 Hz', "Logitech G Pro", "Сеть 10 Gbps"],
        "sort": 1,
    },
    {
        "code": "tournament",
        "name": "Tournament",
        "price_per_hour": 12,
        "description": "Турнирная зона с звукоизоляцией и 360 Hz.",
        "features": ["i9-14900K + RTX 4080", '24.5" 360 Hz', "Zowie / Wooting", "Отдельный вход"],
        "highlight": True,
        "sort": 2,
    },
    {
        "code": "vip",
        "name": "VIP Room",
        "price_per_hour": 16,
        "description": "Приватная комната на 2–6 человек с диваном и мини-баром.",
        "features": ["i9-14900K + RTX 4080", '27" 360 Hz', "Свой кондиционер", "Мини-бар"],
        "sort": 3,
    },
    {
        "code": "console",
        "name": "Console",
        "price_per_hour": 10,
        "description": "PS5 Slim на 65\" 4K — для компании и файтингов.",
        "features": ["PS5 Slim", '65" 4K 120 Hz', "2 × DualSense", "Диван"],
        "sort": 4,
    },
]


class Command(BaseCommand):
    help = "Seed seats, tariffs and demo news (idempotent)"

    @transaction.atomic
    def handle(self, *args, **options):
        created_seats = 0
        for number, zone, cpu, gpu, monitor in SEATS:
            _, created = Seat.objects.update_or_create(
                number=number,
                defaults={"zone": zone, "cpu": cpu, "gpu": gpu, "monitor": monitor, "is_active": True},
            )
            created_seats += int(created)

        created_tariffs = 0
        for data in TARIFFS:
            _, created = Tariff.objects.update_or_create(code=data["code"], defaults=data)
            created_tariffs += int(created)

        news, _ = News.objects.get_or_create(
            slug="open-tournament-cs2",
            defaults={
                "title": "Открытый турнир по CS2 — 20 декабря",
                "body": "Призовой фонд 1200 BYN. Формат 5v5, регистрация команд до 18 декабря. "
                        "Вход для зрителей свободный, для участников — бесплатная зона разминки.",
                "published_at": timezone.now() - timedelta(days=2),
            },
        )

        # -------- first admin from environment (no default password) --------
        admin_email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
        admin_password = os.environ.get("ADMIN_PASSWORD", "")
        admin_nick = os.environ.get("ADMIN_NICKNAME", "Администратор")
        admin_status = "пропущен (ADMIN_EMAIL/ADMIN_PASSWORD не заданы)"
        if admin_email and admin_password:
            existing = User.objects.get_by_email(admin_email)
            if existing:
                changed = False
                if not existing.is_staff:
                    existing.is_staff = True
                    changed = True
                if not existing.is_superuser:
                    existing.is_superuser = True
                    changed = True
                if changed:
                    existing.save(update_fields=["is_staff", "is_superuser"])
                admin_status = "обновлён"
            else:
                User.objects.create_superuser(
                    email=admin_email, nickname=admin_nick, password=admin_password
                )
                admin_status = "создан"

        self.stdout.write(self.style.SUCCESS(
            f"seats +{created_seats} (total {Seat.objects.count()}), "
            f"tariffs +{created_tariffs} (total {Tariff.objects.count()}), "
            f"news {news.title!r}, admin: {admin_status}"
        ))
