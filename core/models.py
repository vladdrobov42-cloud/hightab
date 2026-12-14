"""
Persistent security bans.

A WAF that merely answers 403 is a sieve: the same scanner simply sends the
next payload.  A ban is shared by every gunicorn worker, survives a restart
(and, in production, lives in Postgres), and is applied by IP, network prefix
and — for an authenticated attacker — by account.

The raw address is never stored.  ``key`` is a keyed HMAC of the scope and
value, so a database dump does not hand the attacker a list of banned
addresses, while an exact lookup stays O(1).  ``label`` is a masked version
used only for display in the panel.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class SecurityBanManager(models.Manager):
    def active_by_key(self, key: str):
        row = self.filter(key=key).first()
        if row is not None and row.is_current:
            return row
        return None


class SecurityBan(models.Model):
    SCOPE_CHOICES = (
        ("ip", "IP"),
        ("subnet", "Подсеть"),
        ("user", "Аккаунт"),
    )

    scope = models.CharField("Тип", max_length=8, choices=SCOPE_CHOICES, db_index=True)
    key = models.CharField("Ключ (HMAC)", max_length=64, unique=True, db_index=True)
    label = models.CharField("Маскированный адрес", max_length=120, blank=True)
    reason = models.CharField("Причина", max_length=200, blank=True)

    created_at = models.DateTimeField("Создан", auto_now_add=True)
    expires_at = models.DateTimeField("Истекает", null=True, blank=True, db_index=True)
    last_hit_at = models.DateTimeField("Последняя попытка", null=True, blank=True)
    hits = models.PositiveIntegerField("Попыток", default=0)

    is_active = models.BooleanField("Действует", default=True, db_index=True)
    revoked_at = models.DateTimeField("Снят", null=True, blank=True)
    revoked_by = models.CharField("Снял", max_length=120, blank=True)

    objects = SecurityBanManager()

    class Meta:
        verbose_name = "Бан безопасности"
        verbose_name_plural = "Баны безопасности"
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["is_active", "expires_at"])]

    def __str__(self) -> str:
        return f"{self.get_scope_display()} · {self.label or self.key[:12]}"

    @property
    def is_current(self) -> bool:
        return bool(
            self.is_active
            and (self.expires_at is None or self.expires_at > timezone.now())
        )

    @property
    def is_permanent(self) -> bool:
        return self.expires_at is None
