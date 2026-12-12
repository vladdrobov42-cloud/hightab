"""Create or promote a staff account from ADMIN_EMAIL / ADMIN_PASSWORD.

Used by ``entrypoint.sh`` on every boot so the published container always has
an administrator even though the local ``db.sqlite3`` is excluded from the
build (see ``.dockerignore``).

Idempotent:
* no ADMIN_EMAIL / ADMIN_PASSWORD -> does nothing;
* account missing -> created as superuser;
* account exists -> password reset + staff/superuser flags enforced.

Never prints the password.
"""
from __future__ import annotations

import os

from django.core.management.base import BaseCommand
from django.db import transaction

from accounts.models import User


class Command(BaseCommand):
    help = "Создаёт администратора из ADMIN_EMAIL/ADMIN_PASSWORD (идемпотентно)."

    def handle(self, *args, **options):
        email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
        password = os.environ.get("ADMIN_PASSWORD", "")
        nickname = os.environ.get("ADMIN_NICKNAME", "Администратор")

        if not email or not password:
            self.stdout.write("admin: пропущен (ADMIN_EMAIL/ADMIN_PASSWORD не заданы)")
            return

        with transaction.atomic():
            user = User.objects.get_by_email(email)
            if user is None:
                User.objects.create_superuser(
                    email=email, nickname=nickname, password=password
                )
                self.stdout.write(self.style.SUCCESS(f"admin: создан {email}"))
                return

            user.nickname = user.nickname or nickname
            user.is_staff = True
            user.is_superuser = True
            user.is_active = True
            user.locked_until = None
            user.failed_logins = 0
            user.set_password(password)
            user.save()
            self.stdout.write(self.style.SUCCESS(f"admin: обновлён {email}"))
