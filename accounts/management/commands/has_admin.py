"""Exit code 0 when at least one active superuser exists in the database.

Used by ``entrypoint.sh`` so a restart never regenerates (and re-prints) a
password for a panel that is already set up.
"""
from __future__ import annotations

import sys

from django.core.management.base import BaseCommand

from accounts.models import User


class Command(BaseCommand):
    help = "Проверяет, есть ли в базе активный администратор (код возврата 0/1)."

    def handle(self, *args, **options):
        exists = User.objects.filter(is_superuser=True, is_active=True).exists()
        self.stdout.write("admin: есть" if exists else "admin: нет")
        if not exists:
            sys.exit(1)
