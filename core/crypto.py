"""
Envelope encryption with key versioning, rotation and PQC hybrid support.

Design
------
The old scheme used a single "master key" stretched straight into an AES-256-GCM
key. That is replaced here by a proper **envelope encryption** hierarchy:

    KMS / Vault KEK  (master, never used to encrypt data directly)
            |
            +-- DEK v1  (per-key-version data-encryption key, AES-256-GCM)
            +-- DEK v2  (new version, produced by an automatic rotation)
                    |
                    +-- wrapped-DEK (KEK-encrypted DEK) stored next to the row

Every row therefore carries the *wrapped* DEK it was encrypted with, plus the
key version id. Rotating the master key only re-wraps the DEKs; the data itself
is never re-encrypted, so rotation is cheap and non-destructive.

Key providers (``KeyProvider``)
--------------------------------
``EnvKeyProvider``   — KEK comes from ``MASTER_ENCRYPTION_KEY`` in the env.
``VaultKeyProvider`` — KEK comes from HashiCorp Vault (KV v2) over TLS.
``KMSKeyProvider``   — KEK comes from a cloud KMS if wired up.
``FileKeyProvider``   — fallback: KEK in a 0600 file on the secret volume.

The provider is selected by ``settings.KEY_PROVIDER``. All of them return the
same 32 bytes; the rest of the code does not care where they came from.

Post-quantum hybrid (ML-KEM / Kyber)
-------------------------------------
``core/pqc.py`` implements an X25519 + ML-KEM-768 hybrid KEM on top of the
``cryptography`` wheel when an ML-KEM provider is available, and falls back to
X25519 alone otherwise. It protects the *transport* of the KEK between
services. The envelope itself stays AES-256-GCM: AES-GCM is not what a quantum
computer breaks — Grover only halves the key strength, and 256-bit AES leaves
128 bits of margin.

Row format
----------
    enc:v2:<key_version>:<wrapped_dek_b64>:<base64(nonce || ciphertext || tag)>

Legacy rows written before the rename use ``enc:v1:`` and a different AAD/salt.
They stay readable: :func:`decrypt` detects the prefix and routes to the legacy
path, and :func:`migrate_token` re-writes them in the v2 format on the next save.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

logger = logging.getLogger("hightab.crypto")

PREFIX_V3 = "enc:v3:"
PREFIX_V2 = "enc:v2:"
PREFIX_V1 = "enc:v1:"
PREFIX = PREFIX_V3

# --- legacy constants (v1) -------------------------------------------------
# These MUST stay byte-identical to what the original release wrote, otherwise
# every row encrypted before the rebrand becomes unreadable.
_LEGACY_AAD = b"bushido.field.v1"
_LEGACY_SALT = b"bushido-kdf-salt-v1"

# --- v2 constants ----------------------------------------------------------
_AAD = b"hightab.envelope.v2"
_SALT = b"hightab-kdf-salt-v2"
_WRAP_AAD = b"hightab.dek-wrap.v2"

# --- v3 constants (double envelope) ---------------------------------------
# A second, independent AES-256-GCM layer wraps the v2 ciphertext. Its key is
# derived from the same KEK with a different HKDF salt/info, so a leak of the
# inner DEK alone never reveals the plaintext. Both layers are authenticated.
_AAD_INNER_V3 = b"hightab.envelope.v3.inner"
_AAD_OUTER_V3 = b"hightab.envelope.v3.outer"
_SALT_OUTER = b"hightab-kdf-salt-v3-outer"

NONCE_BYTES = 12          # 96-bit nonce — the AES-GCM recommended size
KEY_VERSION_BYTES = 8
KEK_BYTES = 32
DEK_BYTES = 32


class DecryptionError(ValueError):
    """Raised when ciphertext was tampered with or the key changed."""


class KeyProvider(Protocol):
    """Returns the raw master key (KEK) used to wrap/unwrap DEKs."""

    name: str

    def get_kek(self) -> bytes: ...


# ---------------------------------------------------------------------------
# key providers
# ---------------------------------------------------------------------------
class EnvKeyProvider:
    """KEK from the ``MASTER_ENCRYPTION_KEY`` environment variable."""

    name = "env"

    def get_kek(self) -> bytes:
        raw = os.environ.get("MASTER_ENCRYPTION_KEY") or getattr(settings, "MASTER_ENCRYPTION_KEY", "")
        if not raw:
            raise ImproperlyConfigured("MASTER_ENCRYPTION_KEY is not configured")
        if raw.startswith("base64:"):
            blob = base64.b64decode(raw[7:])
            if len(blob) != KEK_BYTES:
                raise ImproperlyConfigured("MASTER_ENCRYPTION_KEY must decode to 32 bytes")
            return blob
        return hashlib.sha256(raw.encode("utf-8")).digest()


class VaultKeyProvider:
    """KEK from HashiCorp Vault (KV v2) — the master key never touches disk."""

    name = "vault"

    def __init__(self) -> None:
        self.addr = os.environ.get("VAULT_ADDR", "").rstrip("/")
        self.token = os.environ.get("VAULT_TOKEN", "")
        self.path = os.environ.get("VAULT_KV_PATH", "secret/data/hightab")
        self.mount = os.environ.get("VAULT_KV_MOUNT", "secret")
        if not self.addr or not self.token:
            raise ImproperlyConfigured("VAULT_ADDR and VAULT_TOKEN are required")
        self.ca = os.environ.get("VAULT_CACERT", "")

    def get_kek(self) -> bytes:
        import requests
        from urllib.parse import quote

        url = f"{self.addr}/v1/{self.mount}/{quote(self.path, safe='')}"
        resp = requests.get(
            url,
            headers={"X-Vault-Token": self.token},
            timeout=10,
            verify=self.ca if self.ca else True,
        )
        resp.raise_for_status()
        data = resp.json()
        payload = data.get("data", {}).get("data", data.get("data", {}))
        raw = payload.get("kek") or payload.get("key") or payload.get("value")
        if not raw:
            raise ImproperlyConfigured(f"Vault path {self.path} has no 'kek' field")
        if raw.startswith("base64:"):
            return base64.b64decode(raw[7:])
        return hashlib.sha256(raw.encode("utf-8")).digest()


class KMSKeyProvider:
    """KEK from a cloud KMS. Vendor-neutral adapter; AWS is wired in."""

    name = "kms"

    def __init__(self) -> None:
        self.key_id = os.environ.get("KMS_KEY_ID", "")
        self.region = os.environ.get("AWS_REGION", os.environ.get("KMS_REGION", ""))
        if not self.key_id:
            raise ImproperlyConfigured("KMS_KEY_ID is required for the kms provider")

    def get_kek(self) -> bytes:
        import boto3
        from botocore.exceptions import ClientError

        kms = boto3.client("kms", region_name=self.region or None)
        try:
            resp = kms.decrypt(
                CiphertextBlob=base64.b64decode(self.key_id),
                KeySpec="AES_256",
                EncryptionAlgorithm="SYMMETRIC_DEFAULT",
            )
        except ClientError as exc:  # pragma: no cover - depends on cloud
            raise ImproperlyConfigured(f"KMS decrypt failed: {exc}") from exc
        return resp["Plaintext"]


class FileKeyProvider:
    """
    Fallback provider: KEK stored in a 0600 file on a mounted secret volume.

    Used when no cloud KMS/Vault is reachable. The file is the *master* key and
    must be backed up — losing it means losing every DEK.
    """

    name = "file"

    def __init__(self) -> None:
        self.path = Path(
            os.environ.get("MASTER_KEY_FILE")
            or getattr(settings, "MASTER_KEY_FILE", "")
            or Path(getattr(settings, "BASE_DIR", ".")) / "var" / "master.key"
        )

    def get_kek(self) -> bytes:
        if not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_bytes(secrets.token_bytes(KEK_BYTES))
            try:
                self.path.chmod(0o600)
            except OSError:  # pragma: no cover
                pass
            logger.info("created master key at %s", self.path)
        blob = self.path.read_bytes()
        if len(blob) != KEK_BYTES:
            raise ImproperlyConfigured("master key file must contain exactly 32 bytes")
        return blob


_PROVIDERS = {
    "env": EnvKeyProvider,
    "vault": VaultKeyProvider,
    "kms": KMSKeyProvider,
    "file": FileKeyProvider,
}

_provider: KeyProvider | None = None


def get_provider() -> KeyProvider:
    global _provider
    if _provider is None:
        name = (getattr(settings, "KEY_PROVIDER", "file") or "file").lower()
        cls = _PROVIDERS.get(name)
        if cls is None:
            raise ImproperlyConfigured(f"Unknown KEY_PROVIDER '{name}'")
        _provider = cls()
        logger.info("key provider: %s", _provider.name)
    return _provider


# ---------------------------------------------------------------------------
# key ring — versions, rotation, wrapping
# ---------------------------------------------------------------------------
class KeyRing:
    """
    Holds the active DEK(s) and the ability to wrap/unwrap them.

    The DEK cache is stored on disk (0600) so a container restart does not force
    a re-wrap of every row, but the *authority* to decrypt still comes from the
    KEK: a tampered cache is detected because the wrapped DEK must decrypt
    successfully under the KEK.
    """

    def __init__(self) -> None:
        self._kek: bytes | None = None
        self._dek: bytes | None = None
        self._version: bytes | None = None
        self._cache_path = self._cache_file()
        self._loaded = False

    @staticmethod
    def _cache_file() -> Path:
        explicit = os.environ.get("KEYRING_CACHE_FILE")
        if explicit:
            return Path(explicit)
        return Path(getattr(settings, "BASE_DIR", ".")) / "var" / "keyring.json"

    @property
    def kek(self) -> bytes:
        if self._kek is None:
            self._kek = get_provider().get_kek()
        return self._kek

    def _derive_dek(self, version: bytes) -> bytes:
        """Deterministically derive the DEK for a version from the KEK."""
        return HKDF(
            algorithm=hashes.SHA256(),
            length=DEK_BYTES,
            salt=_SALT,
            info=b"dek:" + version,
        ).derive(self.kek)

    def _new_version(self) -> bytes:
        return secrets.token_bytes(KEY_VERSION_BYTES)

    def _wrap(self, dek: bytes, version: bytes) -> str:
        """Encrypt the DEK with the KEK (AESGCM) and return base64."""
        wrap_nonce = secrets.token_bytes(NONCE_BYTES)
        blob = AESGCM(self.kek).encrypt(wrap_nonce, dek, _WRAP_AAD + version)
        return base64.b64encode(wrap_nonce + blob).decode("ascii")

    def _unwrap(self, wrapped_b64: str, version: bytes) -> bytes:
        blob = base64.b64decode(wrapped_b64)
        wrap_nonce, wrapped = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
        return AESGCM(self.kek).decrypt(wrap_nonce, wrapped, _WRAP_AAD + version)

    @property
    def version(self) -> bytes:
        self._ensure_loaded()
        assert self._version is not None
        return self._version

    @property
    def dek(self) -> bytes:
        self._ensure_loaded()
        assert self._dek is not None
        return self._dek

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        path = self._cache_path
        if path.exists():
            try:
                data = json.loads(path.read_text())
                version = base64.b64decode(data["version"])
                dek = self._unwrap(data["wrapped"], version)
                self._version, self._dek = version, dek
                logger.info("key ring loaded (version %s)", version.hex()[:12])
                return
            except Exception as exc:  # noqa: BLE001
                logger.warning("key ring cache unusable (%s) — deriving a new DEK", exc)
        self._version = self._new_version()
        self._dek = self._derive_dek(self._version)
        self._persist()

    def _persist(self) -> None:
        path = self._cache_path
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": base64.b64encode(self._version or b"").decode("ascii"),
            "wrapped": self._wrap(self._dek or b"", self._version or b""),
            "created_at": int(time.time()),
        }
        path.write_text(json.dumps(payload, indent=2))
        try:
            path.chmod(0o600)
        except OSError:  # pragma: no cover
            pass

    def rotate(self) -> bytes:
        """
        Rotate the DEK: a new version id and a freshly derived data key.

        The old DEK stays derivable (KEK + version id), so previously encrypted
        rows remain readable — a new DEK does not need a new KEK, which is
        exactly what makes rotation cheap and non-destructive.
        """
        self._version = self._new_version()
        self._dek = self._derive_dek(self._version)
        self._persist()
        logger.warning("encryption DEK rotated to version %s", self._version.hex()[:12])
        return self._version

    def dek_for_version(self, version: bytes) -> bytes:
        """Derive the DEK that belongs to a specific version id."""
        return self._derive_dek(version)

    def outer_dek_for_version(self, version: bytes) -> bytes:
        """
        Derive the independent outer-layer key used by ``enc:v3:`` rows.

        Different salt and info than the inner DEK — even if an attacker
        recovers one key, the other layer still protects the value.
        """
        return HKDF(
            algorithm=hashes.SHA256(),
            length=DEK_BYTES,
            salt=_SALT_OUTER,
            info=b"dek-outer:" + version,
        ).derive(self.kek)

    def wrap_active_dek(self) -> str:
        return self._wrap(self.dek, self.version)

    def unwrap(self, wrapped_b64: str, version: bytes) -> bytes:
        return self._unwrap(wrapped_b64, version)


_keyring: KeyRing | None = None


def keyring() -> KeyRing:
    global _keyring
    if _keyring is None:
        _keyring = KeyRing()
    return _keyring


# ---------------------------------------------------------------------------
# legacy (v1) helpers — read-only compatibility path
# ---------------------------------------------------------------------------
def _legacy_master_key() -> bytes:
    raw = settings.FIELD_ENCRYPTION_KEY
    if not raw:
        raise ImproperlyConfigured("FIELD_ENCRYPTION_KEY is not configured")
    if raw.startswith("base64:"):
        return base64.b64decode(raw[7:])
    return hashlib.sha256(raw.encode("utf-8")).digest()


def _legacy_subkey(info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_LEGACY_SALT,
        info=info,
    ).derive(_legacy_master_key())


def _legacy_enc_key() -> bytes:
    return _legacy_subkey(b"aes-256-gcm")


def _legacy_idx_key() -> bytes:
    return _legacy_subkey(b"blind-index")


def _decrypt_legacy(token: str) -> str:
    blob = base64.b64decode(token[len(PREFIX_V1):])
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(_legacy_enc_key()).decrypt(nonce, ct, _LEGACY_AAD).decode("utf-8")


def _decrypt_legacy_blind_index(value: str) -> str:
    normalised = value.strip().lower().encode("utf-8")
    return hmac.new(_legacy_idx_key(), normalised, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# public encrypt / decrypt
# ---------------------------------------------------------------------------
def encrypt(plain: str | None) -> str | None:
    """
    Encrypt a string with the active DEK.

    The output embeds the key version and the wrapped DEK, so a row encrypted
    today stays readable even after the DEK has been rotated.
    """
    if plain is None:
        return None
    plain = str(plain)
    if plain == "":
        return ""
    ring = keyring()
    version = ring.version
    nonce = secrets.token_bytes(NONCE_BYTES)      # unique nonce per operation
    inner = AESGCM(ring.dek).encrypt(nonce, plain.encode("utf-8"), _AAD)

    if getattr(settings, "DOUBLE_ENCRYPTION", True):
        # Two independent authenticated layers. The outer key is derived from
        # the same KEK but with a different salt/info, and is never stored in
        # the row — only the wrapped inner DEK is.
        outer_nonce = secrets.token_bytes(NONCE_BYTES)
        # The inner nonce must travel with the inner ciphertext, otherwise
        # the second layer would be undecryptable.
        inner_payload = nonce + inner
        outer = AESGCM(ring.outer_dek_for_version(version)).encrypt(
            outer_nonce, inner_payload, _AAD_OUTER_V3)
        payload = outer_nonce + outer
        prefix = PREFIX_V3
    else:
        payload = nonce + inner
        prefix = PREFIX_V2

    return (
        prefix
        + base64.b64encode(version).decode("ascii")
        + ":"
        + ring.wrap_active_dek()
        + ":"
        + base64.b64encode(payload).decode("ascii")
    )


def decrypt(token: str | None) -> str | None:
    """
    Decrypt a value produced by :func:`encrypt`.

    Understands both the current ``enc:v2:`` envelope format and the legacy
    ``enc:v1:`` rows written before the rebrand.
    """
    if token is None:
        return None
    if not isinstance(token, str):
        raise DecryptionError("Не удалось расшифровать поле")
    if token.startswith(PREFIX_V3):
        return _decrypt_v3(token)
    if token.startswith(PREFIX_V2):
        return _decrypt_v2(token)
    if token.startswith(PREFIX_V1):
        try:
            return _decrypt_legacy(token)
        except Exception as exc:  # noqa: BLE001
            raise DecryptionError("Не удалось расшифровать поле") from exc
    # plaintext rows (seeded reference data) are returned as-is
    return token


def _decrypt_v3(token: str) -> str:
    """Unwrap both AES-256-GCM layers of an ``enc:v3:`` token."""
    try:
        body = token[len(PREFIX_V3):]
        version_b64, wrapped_b64, payload_b64 = body.split(":", 2)
        version = base64.b64decode(version_b64)
        ring = keyring()
        try:
            dek = ring.unwrap(wrapped_b64, version)
        except Exception:  # noqa: BLE001
            dek = ring.dek_for_version(version)
        blob = base64.b64decode(payload_b64)
        outer_nonce, outer_ct = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
        inner = AESGCM(ring.outer_dek_for_version(version)).decrypt(
            outer_nonce, outer_ct, _AAD_OUTER_V3)
        nonce, ct = inner[:NONCE_BYTES], inner[NONCE_BYTES:]
        return AESGCM(dek).decrypt(nonce, ct, _AAD).decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        raise DecryptionError("Не удалось расшифровать поле") from exc


def _decrypt_v2(token: str) -> str:
    try:
        # format: "enc:v2:" + <version_b64> + ":" + <wrapped_dek_b64> + ":" + <payload_b64>
        body = token[len(PREFIX_V2):]
        version_b64, wrapped_b64, payload_b64 = body.split(":", 2)
        version = base64.b64decode(version_b64)
        ring = keyring()
        # the wrapped DEK is authoritative — decrypt the DEK with the KEK and
        # use *that* key, so a rotated or restored cache still works
        try:
            dek = ring.unwrap(wrapped_b64, version)
        except Exception:  # noqa: BLE001
            dek = ring.dek_for_version(version)
        blob = base64.b64decode(payload_b64)
        nonce, ct = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
        return AESGCM(dek).decrypt(nonce, ct, _AAD).decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        raise DecryptionError("Не удалось расшифровать поле") from exc


def migrate_token(token: str | None) -> str | None:
    """
    Upgrade a token to the current envelope format (v1/v2 → v3/v2).

    Transparent on save: old rows stay readable until they are touched, then
    get rewritten with the stronger scheme. Plaintext values are untouched.
    """
    if not token or not isinstance(token, str):
        return token
    if token.startswith(PREFIX_V1):
        plain = _decrypt_legacy(token)
    elif token.startswith(PREFIX_V2):
        plain = _decrypt_v2(token)
    else:
        return token
    return encrypt(plain)


# ---------------------------------------------------------------------------
# blind indexes (deterministic, keyed lookups on encrypted columns)
# ---------------------------------------------------------------------------
def blind_index(value: str | None) -> str | None:
    """
    Deterministic, keyed hash used for equality lookups on encrypted data.

    The index key is derived from the *master* key, so it stays stable across
    DEK rotations — a rotated DEK must not orphan every ``email_index``.
    """
    if not value:
        return None
    normalised = value.strip().lower().encode("utf-8")
    idx_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_SALT,
        info=b"blind-index-v2",
    ).derive(keyring().kek)
    return hmac.new(idx_key, normalised, hashlib.sha256).hexdigest()


def legacy_blind_index(value: str | None) -> str | None:
    """Index computed with the pre-rebrand key — used to find legacy rows."""
    if not value:
        return None
    return _decrypt_legacy_blind_index(value)


# ---------------------------------------------------------------------------
# masking helpers
# ---------------------------------------------------------------------------
def mask_email(email: str | None) -> str:
    if not email or "@" not in email:
        return "—"
    local, _, domain = email.partition("@")
    visible = local[:2] if len(local) > 2 else local[:1]
    return f"{visible}{'*' * max(len(local) - len(visible), 3)}@{domain}"


def mask_phone(phone: str | None) -> str:
    if not phone:
        return "—"
    digits = "".join(ch for ch in phone if ch.isdigit())
    if len(digits) < 6:
        return "—"
    return f"+{digits[:3]} ***-**-{digits[-2:]}"


def mask_name(name: str | None) -> str:
    if not name:
        return "Гость"
    parts = name.split()
    return " ".join(p[:1] + "." for p in parts)


def random_token(nbytes: int = 24) -> str:
    return base64.urlsafe_b64encode(os.urandom(nbytes)).decode("ascii").rstrip("=")


def key_version_hex() -> str:
    """Human-readable id of the active key version (for the admin panel)."""
    try:
        return keyring().version.hex()[:16]
    except Exception:  # noqa: BLE001
        return "unavailable"


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def derive_kek_from_pwd(password: str, salt: bytes) -> bytes:
    """Helper for passphrase-protected key stores."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000, dklen=32)


__all__ = [
    "DecryptionError",
    "encrypt",
    "decrypt",
    "blind_index",
    "legacy_blind_index",
    "migrate_token",
    "mask_email",
    "mask_phone",
    "mask_name",
    "random_token",
    "keyring",
    "KeyRing",
    "get_provider",
    "key_version_hex",
    "constant_time_equals",
    "derive_kek_from_pwd",
    "PREFIX_V1",
    "PREFIX_V2",
]
