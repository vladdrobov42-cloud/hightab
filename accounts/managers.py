"""Manager for the encrypted user model.

Lookups go through the blind index, never through the ciphertext column.
"""
from django.contrib.auth.base_user import BaseUserManager

from core import crypto


class UserManager(BaseUserManager):
    use_in_migrations = True

    def _create(self, email: str, nickname: str, password: str | None, **extra):
        if not email:
            raise ValueError("Email обязателен")
        email = email.strip().lower()
        index = crypto.blind_index(email)
        if self.model.objects.filter(email_index=index).exists():
            raise ValueError("Пользователь с таким email уже существует")
        user = self.model(email=email, nickname=nickname or email.split("@")[0], **extra)
        user.email_index = index
        user.set_password(password)
        user.save(using=self._db)
        # ``set_password`` не может записать историю: на момент вызова у
        # объекта ещё нет pk. Дописываем первый пароль здесь, иначе смена
        # пароля обратно на исходный пройдёт проверку на повтор.
        if password:
            try:
                from accounts.models import PasswordHistory

                PasswordHistory.record(user, password)
            except Exception:  # noqa: BLE001
                pass
        return user

    def create_user(self, email: str, nickname: str = "", password: str | None = None, **extra):
        extra.setdefault("is_staff", False)
        extra.setdefault("is_superuser", False)
        return self._create(email, nickname, password, **extra)

    def create_superuser(self, email: str, nickname: str = "", password: str | None = None, **extra):
        extra.setdefault("is_staff", True)
        extra.setdefault("is_superuser", True)
        extra.setdefault("is_active", True)
        return self._create(email, nickname, password, **extra)

    def get_by_email(self, email: str):
        """
        Find a user by email via the blind index.

        Rows created before the rebrand carry an index computed with the old
        key, so a legacy lookup is tried as a fallback and the row is then
        re-indexed to the current key.
        """
        if not email:
            return None
        normalised = email.strip().lower()
        index = crypto.blind_index(normalised)
        user = self.filter(email_index=index).first()
        if user is not None:
            return user

        legacy = crypto.legacy_blind_index(normalised)
        if legacy and legacy != index:
            user = self.filter(email_index=legacy).first()
            if user is not None:
                # transparently upgrade the index to the current key
                user.email_index = index
                user.save(update_fields=["email_index"])
                return user
        return None

    def email_exists(self, email: str) -> bool:
        normalised = email.strip().lower()
        if self.filter(email_index=crypto.blind_index(normalised)).exists():
            return True
        legacy = crypto.legacy_blind_index(normalised)
        return bool(legacy and self.filter(email_index=legacy).exists())
