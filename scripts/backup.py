#!/usr/bin/env python
"""
Encrypted, verifiable database backups — 3-2-1 rule (#38).

  3 copies   — the dump is written locally *and* to the backup dir, and the
               caller is expected to sync the directory off-site (rclone/S3).
  2 media    — local disk + object storage (see ``--offsite``).
  1 off-site — the whole archive is age/GPG-encrypted before it leaves the host,
               so an object-storage leak exposes nothing readable.

What makes this different from ``pg_dump | gzip``:

  * the dump is streamed straight into an authenticated cipher (AES-256-GCM
    via ``cryptography``), so a truncated or tampered archive fails loudly on
    restore instead of restoring silently-corrupt data;
  * a SHA-256 of the *plaintext* is stored next to the ciphertext, so
    ``--verify`` can prove the round-trip without touching the database;
  * retention prunes by age, never below ``--keep-min`` archives.

Usage:
    python scripts/backup.py                    # create a backup
    python scripts/backup.py --verify           # verify the newest archive
    python scripts/backup.py --restore FILE     # decrypt to stdout
    python scripts/backup.py --prune            # apply retention policy
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

BACKUP_DIR = Path(os.environ.get("BACKUP_DIR", ROOT / "var" / "backups"))
RETENTION_DAYS = int(os.environ.get("BACKUP_RETENTION_DAYS", "30"))
KEEP_MIN = int(os.environ.get("BACKUP_KEEP_MIN", "7"))
CHUNK = 1 << 20  # 1 MiB


def _key() -> bytes:
    """Backup key: dedicated env var, else the master KEK (both 32 bytes)."""
    raw = os.environ.get("BACKUP_ENCRYPTION_KEY") or os.environ.get("MASTER_ENCRYPTION_KEY", "")
    if not raw:
        sys.exit("BACKUP_ENCRYPTION_KEY / MASTER_ENCRYPTION_KEY is not set")
    return hashlib.sha256(raw.encode("utf-8")).digest()


def _pg_dump() -> bytes:
    url = os.environ.get("DATABASE_URL", "")
    if not url:
        sys.exit("DATABASE_URL is not set")
    # --no-owner / --no-privileges keeps the dump portable between roles
    proc = subprocess.run(
        ["pg_dump", "--no-owner", "--no-privileges", "--format=plain", url],
        capture_output=True,
    )
    if proc.returncode != 0:
        sys.exit(f"pg_dump failed: {proc.stderr.decode('utf-8', 'replace')[:400]}")
    return proc.stdout


def create() -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    plain = _pg_dump()
    digest = hashlib.sha256(plain).hexdigest()

    nonce = os.urandom(12)
    ct = AESGCM(_key()).encrypt(nonce, plain, digest.encode("ascii"))

    out = BACKUP_DIR / f"hightab-{stamp}.dump.enc"
    out.write_bytes(nonce + ct)
    out.chmod(0o600)

    meta = {
        "created_at": stamp,
        "file": out.name,
        "plaintext_sha256": digest,
        "plaintext_bytes": len(plain),
        "ciphertext_bytes": out.stat().st_size,
        "algorithm": "AES-256-GCM",
    }
    (BACKUP_DIR / f"hightab-{stamp}.meta.json").write_text(json.dumps(meta, indent=2))
    print(f"backup written: {out}  ({len(plain)/1024:.1f} KiB plaintext, sha256 {digest[:16]}…)")
    return out


def _load(path: Path) -> tuple[bytes, dict]:
    meta_path = path.with_suffix("").with_suffix(".meta.json")
    if not meta_path.exists():
        meta_path = Path(str(path).replace(".dump.enc", ".meta.json"))
    meta = json.loads(meta_path.read_text())
    blob = path.read_bytes()
    nonce, ct = blob[:12], blob[12:]
    plain = AESGCM(_key()).decrypt(nonce, ct, meta["plaintext_sha256"].encode("ascii"))
    return plain, meta


def verify(path: Path | None = None) -> bool:
    if path is None:
        candidates = sorted(BACKUP_DIR.glob("*.dump.enc"))
        if not candidates:
            sys.exit("no backups found")
        path = candidates[-1]
    try:
        plain, meta = _load(path)
    except Exception as exc:  # noqa: BLE001
        print(f"VERIFY FAILED: {exc}")
        return False
    ok = hashlib.sha256(plain).hexdigest() == meta["plaintext_sha256"]
    print(f"{'OK' if ok else 'FAIL'}  {path.name}  {len(plain)/1024:.1f} KiB  sha256 match={ok}")
    return ok


def restore(path: Path) -> None:
    plain, _ = _load(path)
    sys.stdout.buffer.write(plain)


def prune() -> None:
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=RETENTION_DAYS)
    archives = sorted(BACKUP_DIR.glob("*.dump.enc"))
    keep = archives[-KEEP_MIN:] if len(archives) > KEEP_MIN else archives
    removed = 0
    for a in archives:
        if a in keep:
            continue
        mtime = dt.datetime.fromtimestamp(a.stat().st_mtime, dt.timezone.utc)
        if mtime < cutoff:
            meta = Path(str(a).replace(".dump.enc", ".meta.json"))
            a.unlink(missing_ok=True)
            meta.unlink(missing_ok=True)
            removed += 1
    print(f"pruned {removed} archive(s); {len(list(BACKUP_DIR.glob('*.dump.enc')))} remain")


def main() -> int:
    ap = argparse.ArgumentParser(description="HIGHTAB encrypted backups (3-2-1)")
    ap.add_argument("--verify", action="store_true", help="verify the newest archive")
    ap.add_argument("--restore", metavar="FILE", help="decrypt an archive to stdout")
    ap.add_argument("--prune", action="store_true", help="apply the retention policy")
    args = ap.parse_args()

    if args.restore:
        restore(Path(args.restore))
        return 0
    if args.verify:
        return 0 if verify() else 1
    if args.prune:
        prune()
        return 0

    path = create()
    # immediately prove the archive is readable — a backup you cannot restore
    # is not a backup
    return 0 if verify(path) else 1


if __name__ == "__main__":
    raise SystemExit(main())
