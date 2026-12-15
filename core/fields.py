"""Reusable encrypted model fields."""
from django.db import models

from core import crypto


def _is_encrypted(value) -> bool:
    """True for any ciphertext produced by v1, v2 or the double-encrypted v3."""
    return isinstance(value, str) and (
        value.startswith(crypto.PREFIX_V3)
        or value.startswith(crypto.PREFIX_V2)
        or value.startswith(crypto.PREFIX_V1)
    )


class EncryptedTextField(models.TextField):
    """Stores AES-256-GCM ciphertext, exposes plaintext to Python code."""

    def get_prep_value(self, value):  # python -> db
        if value is None:
            return None
        return crypto.encrypt(str(value))

    def from_db_value(self, value, expression, connection):  # db -> python
        if value is None:
            return None
        try:
            return crypto.decrypt(value)
        except crypto.DecryptionError:
            return None

    def to_python(self, value):
        if value is None or not isinstance(value, str):
            return value
        if _is_encrypted(value):
            try:
                return crypto.decrypt(value)
            except crypto.DecryptionError:
                return None
        return value


class EncryptedCharField(models.CharField):
    def get_prep_value(self, value):
        if value is None or value == "":
            return value
        return crypto.encrypt(str(value))

    def from_db_value(self, value, expression, connection):
        if value is None:
            return None
        try:
            return crypto.decrypt(value)
        except crypto.DecryptionError:
            return None

    def to_python(self, value):
        if value is None or not isinstance(value, str):
            return value
        if _is_encrypted(value):
            try:
                return crypto.decrypt(value)
            except crypto.DecryptionError:
                return None
        return value


class BlindIndexField(models.CharField):
    """Deterministic HMAC index of an encrypted field (for lookups)."""

    def __init__(self, *args, source_field=None, **kwargs):
        self.source_field = source_field
        kwargs.setdefault("max_length", 64)
        kwargs.setdefault("db_index", True)
        super().__init__(*args, **kwargs)

    def pre_save(self, model_instance, add):
        if self.source_field:
            value = getattr(model_instance, self.source_field, None)
            hashed = crypto.blind_index(value)
            setattr(model_instance, self.attname, hashed)
            return hashed
        return super().pre_save(model_instance, add)
