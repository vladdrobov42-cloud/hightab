"""
Проверки паролей сверх встроенных в Django.

Встроенные валидаторы проверяют длину, совпадение с атрибутами профиля и
попадание в список популярных паролей. Они не проверяют, что пароль
вообще состоит из разных классов символов, и пропускают `aaaaaaaaaaaa`
(12 символов, формально проходит MinimumLength).
"""
import re

from django.core.exceptions import ValidationError


class ComplexityValidator:
    """Требует минимум три класса символов из четырёх."""

    CLASSES = (
        (r"[a-zа-я]", "строчные буквы"),
        (r"[A-ZА-Я]", "заглавные буквы"),
        (r"\d", "цифры"),
        (r"[^\w\s]", "спецсимволы"),
    )

    def validate(self, password, user=None):
        if not password:
            return
        present = [label for pattern, label in self.CLASSES
                   if re.search(pattern, password)]
        if len(present) < 3:
            raise ValidationError(
                "Пароль должен содержать минимум три типа символов из четырёх: "
                "строчные и заглавные буквы, цифры, спецсимволы. Сейчас есть: "
                + (", ".join(present) if present else "ничего"),
                code="password_too_simple",
            )

    def get_help_text(self):
        return ("Минимум 12 символов и три типа символов из четырёх: строчные, "
                "заглавные, цифры, спецсимволы.")


class RepeatedCharsValidator:
    """Отклоняет пароли из повторов и простых последовательностей."""

    SEQUENCES = (
        "0123456789", "9876543210",
        "abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba",
        "qwertyuiop", "asdfghjkl", "zxcvbnm",
    )

    def validate(self, password, user=None):
        if not password:
            return
        low = password.lower()
        # один и тот же символ больше трёх раз подряд
        if re.search(r"(.)\1{3,}", password):
            raise ValidationError(
                "Пароль не должен содержать один и тот же символ больше трёх раз подряд.",
                code="password_repeated_chars",
            )
        # кусок известной последовательности длиной 4+
        for seq in self.SEQUENCES:
            for i in range(len(seq) - 3):
                if seq[i:i + 4] in low:
                    raise ValidationError(
                        "Пароль не должен содержать простых последовательностей "
                        "вроде «1234», «qwerty» или «abcd».",
                        code="password_sequence",
                    )

    def get_help_text(self):
        return "Без повторов вида «aaaa» и последовательностей вроде «1234»."


class PasswordReuseValidator:
    """
    Запрет вернуться к одному из последних паролей.

    NIST SP 800-63B прямо рекомендует такой запрет вместо принудительной
    периодической смены: частая смена без запрета повтора приводит к
    «Пароль1 → Пароль2 → Пароль1». Проверка идёт по ключевому HMAC, поэтому
    сама история бесполезна при утечке базы.

    Валидатор молча пропускает, если истории ещё нет: новые аккаунты и
    пользователи, созданные до включения проверки, не должны блокироваться.
    """

    def validate(self, password, user=None):
        if not password or user is None or not getattr(user, "pk", None):
            return
        try:
            from accounts.models import PasswordHistory

            if PasswordHistory.was_used(user, password):
                raise ValidationError(
                    "Этот пароль уже использовался. Выберите пароль, которого "
                    "не было среди последних пяти.",
                    code="password_reused",
                )
        except ValidationError:
            raise
        except Exception:  # noqa: BLE001 — БД недоступна ≠ пароль плохой
            return

    def get_help_text(self):
        return "Пароль не должен совпадать с одним из последних пяти."
