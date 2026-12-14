"""Custom user model.

Design notes
------------
* ``email`` / ``phone`` / ``nickname`` are stored as AES-256-GCM ciphertext.
* ``email_index`` is a keyed HMAC ("blind index") that allows a unique,
  case-insensitive lookup without ever storing the plaintext address.
* Passwords are hashed with bcrypt (see ``core.hashers``) — never encrypted,
  because they must not be recoverable.
* The admin panel is a *normal* Django user with ``is_staff=True``; there is no
  hard-coded admin password anywhere in the source tree.
"""
from django.contrib.auth.models import AbstractBaseUser, PermissionsMixin
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models
from django.utils import timezone

from accounts.managers import UserManager
from core import crypto
from core.fields import BlindIndexField, EncryptedCharField, EncryptedTextField

phone_validator = RegexValidator(
    regex=r"^\+?[0-9\s\-()]{9,20}$",
    message="Введите телефон в формате +375XXXXXXXXX",
)


class User(AbstractBaseUser, PermissionsMixin):
    # ---- identity ---------------------------------------------------------
    nickname = EncryptedCharField("Ник", max_length=512)
    email = EncryptedCharField("Email", max_length=512)
    email_index = BlindIndexField("Индекс email", source_field="email", unique=True)
    phone = EncryptedCharField("Телефон", max_length=512, blank=True)
    age = models.PositiveSmallIntegerField("Возраст", null=True, blank=True)
    favourite_game = models.CharField("Любимая игра", max_length=32, blank=True)

    # ---- club -------------------------------------------------------------
    balance = models.DecimalField("Баланс", max_digits=10, decimal_places=2, default=0)
    bonus_minutes = models.PositiveIntegerField("Бонусные минуты", default=0)

    # ---- status -----------------------------------------------------------
    is_active = models.BooleanField("Активен", default=True)
    is_staff = models.BooleanField("Администратор", default=False)
    role = models.CharField(
        "Роль", max_length=16, default="client", db_index=True,
        choices=[
            ("owner", "Владелец"),
            ("manager", "Менеджер"),
            ("support", "Поддержка"),
            ("client", "Клиент"),
        ],
    )
    created_at = models.DateTimeField("Создан", auto_now_add=True)

    # ---- brute force / audit ---------------------------------------------
    failed_logins = models.PositiveSmallIntegerField("Неудачных попыток", default=0)
    locked_until = models.DateTimeField("Заблокирован до", null=True, blank=True)
    last_login_ip = models.GenericIPAddressField("Последний IP", null=True, blank=True)
    # Separate from ``is_active``: a security ban is an incident artifact, not
    # a routine deactivation.  Only the security center / admin can lift it.
    is_banned = models.BooleanField("Забанен", default=False, db_index=True)
    banned_at = models.DateTimeField("Забанен когда", null=True, blank=True)
    ban_reason = models.CharField("Причина бана", max_length=200, blank=True)

    # ---- credential lifecycle --------------------------------------------
    password_changed_at = models.DateTimeField("Пароль изменён", default=timezone.now)
    # bumped on every password change; stored in the session so that a
    # password change instantly kills every other session of this user
    auth_epoch = models.PositiveIntegerField("Эпоха авторизации", default=1)
    mfa_enabled = models.BooleanField("MFA включена", default=False)
    last_mfa_at = models.DateTimeField("MFA пройдена", null=True, blank=True)

    objects = UserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["nickname"]

    class Meta:
        verbose_name = "Гость"
        verbose_name_plural = "Гости"
        ordering = ["-created_at"]

    # ------------------------------------------------------------------
    def __str__(self) -> str:
        return self.nickname or "Гость"

    def clean(self):
        super().clean()
        if self.age is not None and self.age < 14:
            raise ValidationError({"age": "Минимальный возраст — 14 лет"})

    # ---- lockout helpers ---------------------------------------------
    @property
    def is_locked(self) -> bool:
        return bool(self.locked_until and self.locked_until > timezone.now())

    def register_failure(self, limit: int, minutes: int) -> None:
        self.failed_logins += 1
        if self.failed_logins >= limit:
            self.locked_until = timezone.now() + timezone.timedelta(minutes=minutes)
            self.failed_logins = 0
        self.save(update_fields=["failed_logins", "locked_until"])

    def reset_failures(self) -> None:
        self.failed_logins = 0
        self.locked_until = None
        self.save(update_fields=["failed_logins", "locked_until"])

    # ---- convenience --------------------------------------------------
    @property
    def masked_email(self) -> str:
        return crypto.mask_email(self.email)

    @property
    def masked_phone(self) -> str:
        return crypto.mask_phone(self.phone)

    @property
    def initials(self) -> str:
        return (self.nickname or "H")[:2].upper()

    # ---- MFA ----------------------------------------------------------
    @property
    def has_totp(self) -> bool:
        """True when a confirmed TOTP secret exists."""
        totp = getattr(self, "totp", None)
        return bool(totp and totp.confirmed)

    @property
    def has_passkeys(self) -> bool:
        return self.passkeys.exists()

    @property
    def mfa_ready(self) -> bool:
        """True when the user can complete a second factor."""
        return self.has_totp or self.has_passkeys

    def mfa_required(self) -> bool:
        """
        Whether a second factor is mandatory for this account.

        Staff accounts always require it when ``MFA_REQUIRED_FOR_STAFF`` is on;
        regular guests can opt in.
        """
        from django.conf import settings

        if self.is_staff and getattr(settings, "MFA_REQUIRED_FOR_STAFF", True):
            return True
        return bool(self.mfa_enabled)

    # ---- roles ---------------------------------------------------------
    @property
    def role_label(self) -> str:
        return dict(self._meta.get_field("role").choices).get(self.role, self.role)

    def has_role(self, *roles: str) -> bool:
        return self.role in roles

    @property
    def is_owner(self) -> bool:
        return self.role == "owner"

    @property
    def is_manager(self) -> bool:
        """Owner or manager — the two roles allowed to change club data."""
        return self.role in ("owner", "manager")

    @property
    def is_support(self) -> bool:
        """Read-only operator: sees bookings and messages, changes nothing."""
        return self.role == "support"

    def can(self, capability: str) -> bool:
        """
        Capability check used by the admin panel.

        Capabilities map to roles rather than to Django's per-model
        add/change/delete flags, because the business rule is "a support
        agent may read bookings but never edit prices" — a per-model flag
        cannot express that split.
        """
        matrix = {
            "view_dashboard": ("owner", "manager", "support"),
            "view_bookings": ("owner", "manager", "support"),
            "edit_bookings": ("owner", "manager"),
            "view_seats": ("owner", "manager", "support"),
            "edit_seats": ("owner", "manager"),
            "edit_tariffs": ("owner",),
            "edit_news": ("owner", "manager"),
            "view_messages": ("owner", "manager", "support"),
            "edit_messages": ("owner", "manager", "support"),
            "view_users": ("owner", "manager", "support"),
            "edit_users": ("owner", "manager"),
            "view_audit": ("owner", "manager"),
            "view_security": ("owner",),
            "export_data": ("owner", "manager"),
        }
        allowed = matrix.get(capability, ())
        if self.role == "owner":
            return True
        return self.role in allowed

    # ---- credential lifecycle -----------------------------------------
    def on_password_changed(self) -> None:
        """
        Called after the password changes.

        Bumps ``auth_epoch`` (which invalidates every other session) and
        records the change time.
        """
        self.auth_epoch = (self.auth_epoch or 1) + 1
        self.password_changed_at = timezone.now()
        self.save(update_fields=["auth_epoch", "password_changed_at"])

    def revoke_all_sessions(self) -> int:
        from core.mfa import revoke_all_sessions

        return revoke_all_sessions(self)

    def set_password(self, raw_password):
        """
        Set the password and remember it in the reuse history.

        The history stores a keyed HMAC of the *plaintext*, not a hash: hashes
        are salted per-password, so two identical passwords produce different
        hashes and comparing them would never catch a reuse. HMAC with a
        server-side key is deterministic (so reuse is detectable) but not
        reversible (so the list is useless to an attacker who dumps the DB).
        """
        super().set_password(raw_password)
        if self.pk and raw_password:
            try:
                PasswordHistory.record(self, raw_password)
            except Exception:  # noqa: BLE001 — история не должна ломать вход
                pass


# ===========================================================================
# multi-factor authentication: TOTP, recovery codes, passkeys, sessions
# ===========================================================================
class TOTPSecret(models.Model):
    """
    RFC 6238 TOTP seed for a user.

    The seed is encrypted at rest. ``confirmed`` stays False until the user
    successfully enters a code — otherwise a mis-scanned QR would lock them
    out of their own account.
    """

    user = models.OneToOneField(
        "accounts.User", on_delete=models.CASCADE, related_name="totp",
        verbose_name="Пользователь",
    )
    secret = EncryptedCharField("Секрет", max_length=512)
    confirmed = models.BooleanField("Подтверждён", default=False)
    created_at = models.DateTimeField("Создан", auto_now_add=True)
    last_used_at = models.DateTimeField("Использован", null=True, blank=True)
    # prevents replay of the same code twice
    last_used_counter = models.BigIntegerField("Последний счётчик", default=0)

    class Meta:
        verbose_name = "TOTP-ключ"
        verbose_name_plural = "TOTP-ключи"

    def __str__(self) -> str:
        return f"TOTP · {self.user} ({'активен' if self.confirmed else 'не подтверждён'})"


class RecoveryCode(models.Model):
    """Single-use recovery code for when the authenticator is lost."""

    user = models.ForeignKey(
        "accounts.User", on_delete=models.CASCADE, related_name="recovery_codes",
        verbose_name="Пользователь",
    )
    code_hash = EncryptedCharField("Хеш кода", max_length=512)
    used_at = models.DateTimeField("Использован", null=True, blank=True)
    created_at = models.DateTimeField("Создан", auto_now_add=True)

    class Meta:
        verbose_name = "Код восстановления"
        verbose_name_plural = "Коды восстановления"
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Код восстановления · {self.user} · {'использован' if self.used_at else 'активен'}"


class Passkey(models.Model):
    """
    A WebAuthn / FIDO2 credential (passkey).

    The public key and credential id are stored as returned by the
    authenticator; the *private* key never leaves the device (it lives in the
    platform authenticator: Touch ID, Windows Hello, Android security key).
    """

    user = models.ForeignKey(
        "accounts.User", on_delete=models.CASCADE, related_name="passkeys",
        verbose_name="Пользователь",
    )
    credential_id = models.CharField("Credential ID", max_length=255, unique=True)
    public_key = EncryptedTextField("Публичный ключ")
    sign_count = models.BigIntegerField("Счётчик подписей", default=0)
    transports = models.CharField("Транспорты", max_length=255, blank=True)
    device_name = models.CharField("Устройство", max_length=120, blank=True)
    aaguid = models.CharField("AAGUID", max_length=64, blank=True)
    backed_up = models.BooleanField("Синхронизирован", default=False)
    created_at = models.DateTimeField("Создан", auto_now_add=True)
    last_used_at = models.DateTimeField("Использован", null=True, blank=True)

    class Meta:
        verbose_name = "Passkey"
        verbose_name_plural = "Passkeys"
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.device_name or 'Passkey'} · {self.user}"


class WebAuthnChallenge(models.Model):
    """Short-lived challenge for a WebAuthn ceremony."""

    challenge = models.CharField("Challenge", max_length=255, unique=True)
    user = models.ForeignKey(
        "accounts.User", on_delete=models.CASCADE, related_name="webauthn_challenges",
        null=True, blank=True, verbose_name="Пользователь",
    )
    purpose = models.CharField("Назначение", max_length=32, default="login")
    created_at = models.DateTimeField("Создан", auto_now_add=True)
    expires_at = models.DateTimeField("Истекает")

    class Meta:
        verbose_name = "WebAuthn challenge"
        verbose_name_plural = "WebAuthn challenges"
        ordering = ["-created_at"]

    def __bool__(self) -> bool:
        return self.expires_at > timezone.now()

    def __str__(self) -> str:
        return f"{self.purpose} · {self.created_at:%H:%M:%S}"


class DeviceSession(models.Model):
    """
    A server-side record of an authenticated session.

    Enables: showing the user where they are logged in, and *revoking* every
    session instantly when the password changes.
    """

    user = models.ForeignKey(
        "accounts.User", on_delete=models.CASCADE, related_name="device_sessions",
        verbose_name="Пользователь",
    )
    session_key = models.CharField("Ключ сессии", max_length=64, unique=True)
    device_label = models.CharField("Устройство", max_length=160, blank=True)
    ip = models.GenericIPAddressField("IP", null=True, blank=True)
    fingerprint = models.CharField("Отпечаток", max_length=64, blank=True)
    user_agent = models.CharField("User-Agent", max_length=300, blank=True)
    created_at = models.DateTimeField("Создан", auto_now_add=True)
    last_seen_at = models.DateTimeField("Последняя активность", auto_now=True)
    revoked_at = models.DateTimeField("Отозван", null=True, blank=True)
    mfa_verified = models.BooleanField("MFA пройдена", default=False)

    class Meta:
        verbose_name = "Сессия устройства"
        verbose_name_plural = "Сессии устройств"
        ordering = ["-last_seen_at"]

    def __str__(self) -> str:
        return f"{self.device_label or self.ip or 'unknown'} · {self.user}"

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None


class PasswordHistory(models.Model):
    """
    История последних паролей — запрет на повторное использование.

    Хранится не хеш пароля (у каждого хеша своя соль, поэтому одинаковые
    пароли дают разные хеши и сравнение бесполезно), а ключевой HMAC от
    самого пароля: детерминированный — значит повтор ловится, и необратимый —
    значит дамп базы не даёт списка паролей.
    """

    user = models.ForeignKey(
        "accounts.User", on_delete=models.CASCADE, related_name="password_history",
        verbose_name="Пользователь",
    )
    password_hash = EncryptedCharField("Хеш пароля", max_length=512)
    created_at = models.DateTimeField("Создан", auto_now_add=True)

    class Meta:
        verbose_name = "История паролей"
        verbose_name_plural = "История паролей"
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.user} · {self.created_at:%d.%m.%Y}"

    # -- helpers -------------------------------------------------------
    @staticmethod
    def fingerprint(raw: str) -> str:
        import hashlib
        import hmac

        from django.conf import settings

        key = (getattr(settings, "PASSWORD_HISTORY_KEY", "") or settings.SECRET_KEY)
        return hmac.new(
            key.encode("utf-8"),
            b"pw-history-v1\x00" + raw.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    @classmethod
    def record(cls, user, raw: str, keep: int = 5) -> None:
        """Запомнить пароль и обрезать историю до ``keep`` записей."""
        cls.objects.create(user=user, password_hash=cls.fingerprint(raw))
        stale = list(
            cls.objects.filter(user=user)
            .order_by("-created_at")
            .values_list("pk", flat=True)[keep:]
        )
        if stale:
            cls.objects.filter(pk__in=stale).delete()

    @classmethod
    def was_used(cls, user, raw: str) -> bool:
        """
        Использовался ли пароль раньше.

        Сравнение идёт в Python, а не в SQL. ``password_hash`` — шифрованное
        поле, а AES-GCM недетерминирован: два шифрования одной строки дают
        разные байты, поэтому ``filter(password_hash=...)`` не нашёл бы ничего
        никогда. Историю читаем целиком — это максимум пять строк.
        """
        needle = cls.fingerprint(raw)
        return any(
            row == needle
            for row in cls.objects.filter(user=user).values_list("password_hash", flat=True)
        )
