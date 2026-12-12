"""
Argon2id password hashing (replaces bcrypt).

Why Argon2id
------------
bcrypt is intentionally slow and GPU-unfriendly, but its 72-byte input limit
and 32-bit cost parameter make it a weaker choice than Argon2id against
dedicated ASIC/FPGA rigs. Argon2id is the hybrid variant: it resists both
side-channel (cache-timing) attacks and GPU/ASIC parallelism.

Django ships an Argon2 hasher (``django.contrib.auth.hashers.Argon2PasswordHasher``)
that requires the ``argon2-cffi`` package. It is used as the **primary** hasher
here; bcrypt stays in the list only as a *fallback* so that hashes written by
the previous release keep verifying, and they are transparently re-hashed to
Argon2id on the next successful login.
"""
from django.contrib.auth.hashers import Argon2PasswordHasher as DjangoArgon2
from django.contrib.auth.hashers import BCryptSHA256PasswordHasher as DjangoBcrypt
from django.contrib.auth.hashers import PBKDF2PasswordHasher as DjangoPBKDF2
from django.contrib.auth.hashers import ScryptPasswordHasher as DjangoScrypt


class Argon2idPasswordHasher(DjangoArgon2):
    """
    Argon2id tuned for a modest server vCPU.

    Defaults (64 MiB memory, 3 iterations, 4 lanes) are roughly 50-70 ms per
    hash on a 2-core container — comfortably above the OWASP recommendation
    while staying under the ~250 ms a login page can absorb. ``memory_cost``
    is expressed in KiB by Django (65536 = 64 MiB).
    """

    time_cost = 3
    memory_cost = 65536      # 64 MiB
    parallelism = 4
    algorithm = "argon2id"


class BcryptSHA256PasswordHasher(DjangoBcrypt):
    """Legacy fallback — verifies pre-Argon2 hashes, never creates new ones."""

    rounds = 13


class PBKDF2PasswordHasher(DjangoPBKDF2):
    """Last-resort fallback for very old rows."""

    iterations = 870_000


class ScryptPasswordHasher(DjangoScrypt):
    """Optional fallback; enabled when ``argon2-cffi`` is unavailable."""

    n = 2**16
    r = 8
    p = 1
    maxmem = 0
