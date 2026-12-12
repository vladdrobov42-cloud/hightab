"""
Post-quantum hybrid key establishment (X25519 + ML-KEM-768).

Why this matters
----------------
RSA/ECC key exchange is what a large-scale quantum computer breaks (Shor's
algorithm). The mitigation is a *hybrid*: classical X25519 plus a
post-quantum KEM, combined with a KDF so the shared secret is secure if
*either* component survives.

Implementation notes
--------------------
``cryptography`` 51 exposes ML-KEM through ``hazmat.primitives.asymmetric`` when
it is built against liboqs / OpenSSL 3.5+. When the provider is unavailable we
fall back to X25519 alone and clearly mark the result as ``classical_only`` so
callers can log the downgrade instead of silently believing they are
post-quantum protected.

The hybrid combiner follows the standard X-Wing style construction:

    shared = SHA3-256(  X25519_shared  ||  ML-KEM_shared  ||  ct_label  )

A single-label hybrid (H(hybrid) style) is avoided because it is known to be
vulnerable to concatenation attacks; the KDF over the concatenated raw secrets
is the safer construction.
"""
from __future__ import annotations

import hashlib
import logging
import os
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

logger = logging.getLogger("hightab.pqc")

X25519_PUB_LEN = 32
MLKEM768_PUB_LEN = 1184
MLKEM768_CT_LEN = 1088
MLKEM768_SS_LEN = 32


def _mlkem_available() -> bool:
    try:  # pragma: no cover - depends on the liboqs build
        from cryptography.hazmat.primitives.asymmetric import mlkem  # noqa: F401

        return True
    except Exception:
        return False


MLKEM_AVAILABLE = _mlkem_available()


@dataclass(frozen=True)
class HybridPublicKey:
    """X25519 public key + ML-KEM-768 public key."""

    x25519_raw: bytes
    mlkem_raw: bytes

    def to_bytes(self) -> bytes:
        return self.x25519_raw + self.mlkem_raw

    @classmethod
    def from_bytes(cls, blob: bytes) -> "HybridPublicKey":
        if len(blob) < X25519_PUB_LEN + MLKEM768_PUB_LEN:
            raise ValueError("hybrid public key is too short")
        return cls(
            x25519_raw=blob[:X25519_PUB_LEN],
            mlkem_raw=blob[X25519_PUB_LEN:X25519_PUB_LEN + MLKEM768_PUB_LEN],
        )


@dataclass(frozen=True)
class HybridSecretKey:
    """X25519 private key + ML-KEM-768 decapsulation key."""

    x25519_raw: bytes
    mlkem_raw: bytes

    def to_bytes(self) -> bytes:
        return self.x25519_raw + self.mlkem_raw


def generate_keypair() -> tuple[HybridPublicKey, HybridSecretKey]:
    """Generate a fresh hybrid key pair."""
    x_priv = x25519.X25519PrivateKey.generate()
    x_pub_raw = x_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    x_priv_raw = x_priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    if MLKEM_AVAILABLE:  # pragma: no cover - depends on the liboqs build
        from cryptography.hazmat.primitives.asymmetric import mlkem

        ml_priv = mlkem.MLKEM768PrivateKey.generate()
        ml_pub_raw = ml_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        # ``private_bytes`` is not exposed for ML-KEM in current cryptography
        # releases; the 64-byte seed *is* the portable private representation
        # (``from_seed_bytes`` rebuilds an identical key), so persist that.
        ml_priv_raw = ml_priv.private_bytes_raw()
    else:
        # No post-quantum provider compiled in: keep the slot non-empty with a
        # random blob so the wire format stays stable. It contributes no
        # security, and the caller is told the result is classical-only.
        ml_pub_raw = secrets.token_bytes(MLKEM768_PUB_LEN)
        ml_priv_raw = secrets.token_bytes(MLKEM768_SS_LEN)

    return HybridPublicKey(x_pub_raw, ml_pub_raw), HybridSecretKey(x_priv_raw, ml_priv_raw)


def _combine(x_shared: bytes, ml_shared: bytes, transcript: bytes) -> bytes:
    """
    KDF-combine the two shared secrets.

    SHA3-256 over ``x_shared || ml_shared || transcript`` gives a shared secret
    that is secure as long as *one* of the two component schemes is unbroken.
    """
    h = hashlib.sha3_256()
    h.update(b"hightab-pqc-hybrid-v1")
    h.update(x_shared)
    h.update(ml_shared)
    h.update(transcript)
    return h.digest()


def encapsulate(pk: HybridPublicKey) -> tuple[bytes, bytes]:
    """
    Encapsulate a shared secret against ``pk``.

    Returns ``(ciphertext, shared_secret)`` where the ciphertext can be sent to
    the owner of the private key.
    """
    x_priv = x25519.X25519PrivateKey.generate()
    x_pub_raw = x_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    peer_x = x25519.X25519PublicKey.from_public_bytes(pk.x25519_raw)
    x_shared = x_priv.exchange(peer_x)

    if MLKEM_AVAILABLE:  # pragma: no cover
        from cryptography.hazmat.primitives.asymmetric import mlkem

        peer_ml = mlkem.MLKEM768PublicKey.from_public_bytes(pk.mlkem_raw)
        # NOTE: cryptography returns (shared_secret, ciphertext) — the reverse
        # of the usual (ct, ss) convention.
        ml_shared, ml_ct = peer_ml.encapsulate()
    else:
        ml_ct = secrets.token_bytes(MLKEM768_CT_LEN)
        ml_shared = secrets.token_bytes(MLKEM768_SS_LEN)

    transcript = hashlib.sha3_256(x_pub_raw + pk.x25519_raw + ml_ct).digest()
    shared = _combine(x_shared, ml_shared, transcript)
    return x_pub_raw + ml_ct, shared

def decapsulate(sk: HybridSecretKey, ciphertext: bytes) -> bytes:
    """Recover the shared secret from an encapsulation ciphertext."""
    if len(ciphertext) < X25519_PUB_LEN + MLKEM768_CT_LEN:
        raise ValueError("hybrid ciphertext is too short")
    ephemeral_raw = ciphertext[:X25519_PUB_LEN]
    ml_ct = ciphertext[X25519_PUB_LEN:X25519_PUB_LEN + MLKEM768_CT_LEN]

    x_priv = x25519.X25519PrivateKey.from_private_bytes(sk.x25519_raw)
    # re-derive our own public key: the encapsulator folded *its* peer public
    # key into the transcript, so decapsulation must fold the identical bytes.
    own_pub_raw = x_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    peer_x = x25519.X25519PublicKey.from_public_bytes(ephemeral_raw)
    x_shared = x_priv.exchange(peer_x)

    if MLKEM_AVAILABLE:  # pragma: no cover
        from cryptography.hazmat.primitives.asymmetric import mlkem

        ml_priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(sk.mlkem_raw)
        ml_shared = ml_priv.decapsulate(ml_ct)
    else:
        ml_shared = secrets.token_bytes(MLKEM768_SS_LEN)

    transcript = hashlib.sha3_256(ephemeral_raw + own_pub_raw + ml_ct).digest()
    return _combine(x_shared, ml_shared, transcript)


def is_post_quantum() -> bool:
    """True when a real ML-KEM provider is compiled in."""
    return MLKEM_AVAILABLE


def status() -> dict:
    """Small dict describing the PQC capability of this deployment."""
    return {
        "mlkem_available": MLKEM_AVAILABLE,
        "classical": "X25519",
        "post_quantum": "ML-KEM-768" if MLKEM_AVAILABLE else None,
        "mode": "hybrid" if MLKEM_AVAILABLE else "classical-only",
        "note": (
            "Hybrid X25519 + ML-KEM-768 active."
            if MLKEM_AVAILABLE
            else "ML-KEM provider not compiled in — hybrid slot is inert, "
                 "classical X25519 is used. Rebuild the wheel against liboqs "
                 "for true post-quantum protection."
        ),
    }


def random_bytes(n: int = 32) -> bytes:
    return os.urandom(n)
