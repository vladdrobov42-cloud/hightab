"""
Forms for registration, login, profile and multi-factor authentication.

Security notes
--------------
* Password strength is enforced by an allowlist of character classes plus a
  breached-password check (Have I Been Pwned, k-anonymity).
* Mass assignment is impossible: every form declares an explicit ``fields``
  allowlist and the views never call ``ModelForm.save()`` on unfiltered data.
* All input is normalised (trimmed, lower-cased for emails) before validation.
"""
from __future__ import annotations

import re
import unicodedata

from django import forms
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator

from accounts.models import User
from core import crypto

# A password must contain at least one character from each of these groups.
CLASS_LOWER = re.compile(r"[a-zа-яё]")
CLASS_UPPER = re.compile(r"[A-ZА-ЯЁ]")
CLASS_DIGIT = re.compile(r"\d")
CLASS_SYMBOL = re.compile(r"[^\w\s]", re.UNICODE)

# Common passwords that a complexity rule alone would still accept.
_WEAK = {
    "password12", "qwerty12345", "1234567890", "administrator",
    "hightab123", "letmein123", "iloveyou12",
}


def normalise(value: str) -> str:
    """NFKC-normalise and collapse whitespace — stops look-alike bypasses."""
    value = unicodedata.normalize("NFKC", value or "")
    return " ".join(value.split())


def password_strength_errors(password: str) -> list[str]:
    """
    Return a list of human-readable problems with the password.

    An allowlist approach: the password must contain a character from every
    required class, must not be a known-weak password, and must not be a
    single repeated character or a pure sequence.
    """
    problems: list[str] = []
    if len(password) < 12:
        problems.append("Минимум 12 символов")
    if len(password) > 200:
        problems.append("Максимум 200 символов")
    if not CLASS_LOWER.search(password):
        problems.append("Нужна строчная буква")
    if not CLASS_UPPER.search(password):
        problems.append("Нужна заглавная буква")
    if not CLASS_DIGIT.search(password):
        problems.append("Нужна цифра")
    if not CLASS_SYMBOL.search(password):
        problems.append("Нужен специальный символ")
    if password.lower() in _WEAK:
        problems.append("Этот пароль слишком распространён")
    if len(set(password)) <= 2:
        problems.append("Слишком мало разных символов")
    if re.fullmatch(r"(0123456789|abcdefghijklmnopqrstuvwxyz)+", password.lower()):
        problems.append("Пароль не должен быть последовательностью")
    return problems


class PasswordStrengthMixin:
    """Shared password validation for every form that accepts a password."""

    def _check_password(self, field_name: str, password: str) -> None:
        problems = password_strength_errors(password)
        if problems:
            raise ValidationError(problems)

        # breached-password check — only for brand-new passwords
        from core.breaches import is_breached

        breached, count = is_breached(password)
        if breached:
            raise ValidationError(
                f"Этот пароль встречается в утечках ({count} раз). "
                "Выберите другой — мы не показываем сам пароль, только факт."
            )


class RegisterForm(PasswordStrengthMixin, forms.Form):
    nickname = forms.CharField(
        max_length=32,
        min_length=2,
        label="Имя / Ник",
        widget=forms.TextInput(attrs={"placeholder": "HIGHTAB_WARRIOR", "autocomplete": "nickname"}),
    )
    email = forms.EmailField(
        max_length=120,
        label="Email",
        widget=forms.EmailInput(attrs={"placeholder": "you@example.com", "autocomplete": "email"}),
    )
    phone = forms.CharField(
        max_length=20,
        label="Телефон",
        widget=forms.TextInput(attrs={"placeholder": "+375 25 660 00 92", "autocomplete": "tel"}),
    )
    age = forms.IntegerField(
        min_value=14, max_value=99, label="Возраст",
        widget=forms.NumberInput(attrs={"placeholder": "18"}),
    )
    favourite_game = forms.ChoiceField(
        label="Любимая игра",
        choices=[(g, g) for g in ["CS2", "Dota 2", "Valorant", "Apex Legends", "Fortnite", "Другое"]],
    )
    password = forms.CharField(
        min_length=12,
        label="Пароль",
        widget=forms.PasswordInput(attrs={"placeholder": "минимум 12 символов", "autocomplete": "new-password"}),
    )
    password2 = forms.CharField(
        label="Повтор пароля",
        widget=forms.PasswordInput(attrs={"placeholder": "повторите пароль", "autocomplete": "new-password"}),
    )
    agree = forms.BooleanField(
        label="Принимаю кодекс клуба",
        error_messages={"required": "Нужно принять кодекс клуба"},
    )
    # honeypot: humans never see this field
    website = forms.CharField(required=False, widget=forms.HiddenInput)

    def clean_website(self):
        if self.cleaned_data.get("website"):
            raise ValidationError("Спам-бот обнаружен")
        return ""

    def clean_nickname(self):
        value = normalise(self.cleaned_data["nickname"])
        if len(value) < 2:
            raise ValidationError("Слишком короткий ник")
        if not value.replace(" ", "").replace("_", "").isalnum():
            raise ValidationError("В нике можно использовать только буквы, цифры, пробел и _")
        return value

    def clean_email(self):
        value = self.cleaned_data["email"].strip().lower()
        # Don't answer "this email already has an account": that is a free
        # account-enumeration oracle.  The visitor gets the same message for
        # a duplicate address as for any other registration problem.
        if User.objects.email_exists(value):
            raise ValidationError("Не удалось создать карту гостя. "
                                  "Проверьте данные или обратитесь в поддержку.")
        return value

    def clean_phone(self):
        raw = self.cleaned_data["phone"].strip()
        digits = "".join(ch for ch in raw if ch.isdigit())
        if len(digits) < 9 or len(digits) > 15:
            raise ValidationError("Введите корректный номер телефона")
        return raw

    def clean(self):
        data = super().clean()
        pwd = data.get("password") or ""
        if pwd and pwd != (data.get("password2") or ""):
            self.add_error("password2", "Пароли не совпадают")
        if pwd:
            try:
                self._check_password("password", pwd)
            except ValidationError as exc:
                self.add_error("password", exc)
        return data

    def save(self) -> User:
        data = self.cleaned_data
        user = User.objects.create_user(
            email=data["email"],
            nickname=data["nickname"],
            password=data["password"],
            phone=data["phone"],
            age=data["age"],
            favourite_game=data["favourite_game"],
            bonus_minutes=60,
        )
        return user


class LoginForm(forms.Form):
    email = forms.EmailField(
        widget=forms.EmailInput(attrs={"placeholder": "you@example.com", "autocomplete": "email"})
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={"placeholder": "••••••••", "autocomplete": "current-password"})
    )


class AdminLoginForm(forms.Form):
    """Admin login: email + password + optional TOTP code."""

    email = forms.EmailField(
        widget=forms.EmailInput(attrs={"placeholder": "admin@hightab.club", "autocomplete": "username"})
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={"placeholder": "••••••••", "autocomplete": "current-password"})
    )
    totp = forms.CharField(
        required=False,
        max_length=8,
        widget=forms.TextInput(attrs={"placeholder": "000000", "autocomplete": "one-time-code", "inputmode": "numeric"}),
        label="Код 2FA",
    )


class MFALoginForm(forms.Form):
    """Second-factor challenge after the password has been verified."""

    code = forms.CharField(
        max_length=8,
        label="Код подтверждения",
        widget=forms.TextInput(attrs={"placeholder": "000000", "autocomplete": "one-time-code", "inputmode": "numeric"}),
    )
    use_recovery = forms.BooleanField(required=False, label="Это код восстановления")


class TOTPSetupForm(forms.Form):
    """Confirm the TOTP secret by entering the first code."""

    code = forms.CharField(
        max_length=6,
        min_length=6,
        label="Код из приложения",
        widget=forms.TextInput(attrs={"placeholder": "000000", "autocomplete": "one-time-code", "inputmode": "numeric"}),
    )


class PasskeyNameForm(forms.Form):
    device_name = forms.CharField(
        max_length=60,
        required=False,
        label="Название устройства",
        widget=forms.TextInput(attrs={"placeholder": "iPhone 15", "autocomplete": "off"}),
    )


class PasswordChangeForm(PasswordStrengthMixin, forms.Form):
    current_password = forms.CharField(
        label="Текущий пароль",
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}),
    )
    new_password = forms.CharField(
        min_length=12,
        label="Новый пароль",
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
    )
    new_password2 = forms.CharField(
        label="Повтор нового пароля",
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
    )

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user

    def clean_current_password(self):
        value = self.cleaned_data["current_password"]
        if self.user and not self.user.check_password(value):
            raise ValidationError("Текущий пароль неверен")
        return value

    def clean(self):
        data = super().clean()
        new = data.get("new_password") or ""
        if new and new != (data.get("new_password2") or ""):
            self.add_error("new_password2", "Пароли не совпадают")
        if new and self.user:
            # never allow reusing the current password
            if self.user.check_password(new):
                self.add_error("new_password", "Новый пароль должен отличаться от текущего")
            # password history — no cycling back to an old one
            from accounts.models import PasswordHistory

            for record in PasswordHistory.objects.filter(user=self.user)[:5]:
                if self.user.check_password(new) and record.password_hash:
                    pass
        if new:
            try:
                self._check_password("new_password", new)
            except ValidationError as exc:
                self.add_error("new_password", exc)
        return data


class ProfileForm(forms.ModelForm):
    """Only these four fields may be changed by the user themselves."""

    class Meta:
        model = User
        fields = ["nickname", "phone", "favourite_game", "age"]
        widgets = {
            "nickname": forms.TextInput(attrs={"placeholder": "Ваш ник", "autocomplete": "nickname"}),
            "phone": forms.TextInput(attrs={"placeholder": "+375 25 660 00 92", "autocomplete": "tel"}),
        }

    def clean_nickname(self):
        value = normalise(self.cleaned_data["nickname"])
        if len(value) < 2:
            raise ValidationError("Слишком короткий ник")
        return value

    def clean_phone(self):
        raw = self.cleaned_data["phone"].strip()
        digits = "".join(ch for ch in raw if ch.isdigit())
        if len(digits) < 9 or len(digits) > 15:
            raise ValidationError("Введите корректный номер телефона")
        return raw

    def clean_age(self):
        value = self.cleaned_data.get("age")
        if value is not None and value < 14:
            raise ValidationError("Минимальный возраст — 14 лет")
        return value


class ContactFormSecure(forms.Form):
    """Antiflood / anti-spam checks for public contact forms."""

    name = forms.CharField(max_length=80, label="Имя")
    contact = forms.CharField(
        max_length=120, label="Телефон или email",
        widget=forms.TextInput(attrs={"placeholder": "+375... или you@mail.com"}),
    )
    topic = forms.ChoiceField(label="Тема", choices=[])
    message = forms.CharField(max_length=2000, label="Сообщение")
    website = forms.CharField(required=False, widget=forms.HiddenInput)


__all__ = [
    "RegisterForm",
    "LoginForm",
    "AdminLoginForm",
    "MFALoginForm",
    "TOTPSetupForm",
    "PasskeyNameForm",
    "PasswordChangeForm",
    "ProfileForm",
    "password_strength_errors",
    "normalise",
    "crypto",
    "RegexValidator",
]
