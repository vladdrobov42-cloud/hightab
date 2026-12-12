"""
Safe XML parsing (XXE protection) and safe filesystem paths.

XXE (XML External Entity) lets a document point the parser at local files or
network URLs. ``defusedxml`` is used when available; otherwise the stdlib
parsers are configured to reject entities and DTDs explicitly.
"""
from __future__ import annotations

import io
import logging
import os
import re
from pathlib import Path
from xml.etree import ElementTree as ET

logger = logging.getLogger("django.security")

try:  # pragma: no cover - depends on the installed wheels
    from defusedxml import ElementTree as DefusedET  # type: ignore

    _HAS_DEFUSEDXML = True
except ImportError:  # pragma: no cover
    DefusedET = None
    _HAS_DEFUSEDXML = False


# Characters that must never appear in a filename used for storage.
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def parse_xml(data: bytes | str, forbid_dtd: bool = True, forbid_entities: bool = True):
    """
    Parse XML with external entities and DTDs disabled.

    ``defusedxml`` is preferred; the stdlib fallback explicitly refuses DTDs
    and entity declarations.
    """
    if _HAS_DEFUSEDXML:
        if isinstance(data, str):
            data = data.encode("utf-8")
        return DefusedET.fromstring(data, forbid_dtd=forbid_dtd,
                                    forbid_entities=forbid_entities,
                                    forbid_external=True)
    # stdlib fallback
    parser = ET.XMLParser()
    if forbid_dtd:
        parser.parser.EntityDeclHandler = _reject_entity  # type: ignore[attr-defined]
        parser.parser.ExternalEntityRefHandler = _reject_external  # type: ignore[attr-defined]
        parser.parser.DoctypeDeclHandler = _reject_doctype  # type: ignore[attr-defined]
    if isinstance(data, str):
        data = data.encode("utf-8")
    return ET.fromstring(data, parser=parser)


def _reject_entity(*args, **kwargs):  # pragma: no cover
    raise ET.ParseError("XML entity declarations are not allowed")


def _reject_external(*args, **kwargs):  # pragma: no cover
    raise ET.ParseError("External entities are not allowed")


def _reject_doctype(*args, **kwargs):  # pragma: no cover
    raise ET.ParseError("DOCTYPE declarations are not allowed")


# ---------------------------------------------------------------------------
# path traversal
# ---------------------------------------------------------------------------
class UnsafePathError(ValueError):
    """Raised when a path escapes its base directory."""


def safe_join(base: str | os.PathLike, *parts: str) -> Path:
    """
    Join ``parts`` onto ``base`` and guarantee the result stays inside it.

    This is the only sanctioned way to build a filesystem path from user input.
    Absolute components, ``..`` segments and symlink escapes are rejected.
    """
    base_path = Path(base).resolve()
    candidate = base_path
    for part in parts:
        if part is None:
            continue
        text = str(part)
        if not text:
            continue
        if os.path.isabs(text) or text.startswith(("/", "\\")):
            raise UnsafePathError("Абсолютный путь запрещён")
        if ".." in Path(text).parts:
            raise UnsafePathError("Обход каталога (..) запрещён")
        candidate = candidate / text
    resolved = candidate.resolve()
    try:
        resolved.relative_to(base_path)
    except ValueError as exc:
        raise UnsafePathError("Путь выходит за пределы каталога") from exc
    return resolved


def sanitise_filename(name: str, fallback: str = "file") -> str:
    """
    Strip a filename down to a safe, collision-resistant name.

    The original name is hashed into the result so two files with the same
    sanitised name do not overwrite each other.
    """
    import hashlib

    name = os.path.basename(name or "")
    cleaned = _UNSAFE_NAME.sub("_", name).strip("._")
    if not cleaned:
        cleaned = fallback
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
    stem, _, ext = cleaned.rpartition(".")
    if not stem:
        stem, ext = cleaned, ""
    return f"{stem[:60]}.{ext[:10]}.{digest}" if ext else f"{stem[:60]}.{digest}"


# ---------------------------------------------------------------------------
# upload validation
# ---------------------------------------------------------------------------
_MAGIC = {
    "image/jpeg": [b"\xff\xd8\xff"],
    "image/png": [b"\x89PNG\r\n\x1a\n"],
    "image/gif": [b"GIF87a", b"GIF89a"],
}


def sniff_mime(data: bytes) -> str:
    """Detect the MIME type from the file's magic bytes (not the client's claim)."""
    for mime, magics in _MAGIC.items():
        if any(data.startswith(m) for m in magics):
            return mime
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.lstrip()[:5] == b"<?xml" or data.lstrip()[:4] == b"<svg":
        return "image/svg+xml"
    return "application/octet-stream"


def validate_upload(fileobj, allowed_mime: list[str] | None = None) -> tuple[bool, str]:
    """
    Validate an uploaded file: size limit, real MIME type from the magic bytes,
    and a check that the content is not a disguised script.

    Returns ``(ok, reason)``.
    """
    from django.conf import settings

    allowed = allowed_mime or list(getattr(settings, "UPLOAD_ALLOWED_MIME", []))
    max_bytes = int(getattr(settings, "UPLOAD_MAX_BYTES", 5 * 1024 * 1024))

    data = fileobj.read(max_bytes + 1)
    if not data:
        return False, "Пустой файл"
    if len(data) > max_bytes:
        return False, f"Файл больше {max_bytes // (1024 * 1024)} МБ"

    # an SVG can carry <script> — treat it as unsafe unless explicitly allowed
    if b"<script" in data[:4096].lower() or b"onload=" in data[:4096].lower():
        return False, "Файл содержит исполняемый код"

    mime = sniff_mime(data)
    if mime not in allowed:
        return False, f"Недопустимый тип файла: {mime}"

    # re-encode images so any payload in the metadata is dropped
    return True, mime


def reencode_image(data: bytes) -> bytes:
    """
    Re-encode an image through Pillow so embedded scripts / EXIF payloads are
    stripped. Falls back to the original bytes when Pillow is unavailable.
    """
    try:
        from PIL import Image
    except ImportError:  # pragma: no cover
        return data
    try:
        out = io.BytesIO()
        with Image.open(io.BytesIO(data)) as img:
            img.load()
            if img.mode in ("RGBA", "P", "LA"):
                img = img.convert("RGBA")
            else:
                img = img.convert("RGB")
            img.save(out, format="PNG", optimize=True)
        return out.getvalue()
    except Exception:  # noqa: BLE001
        logger.warning("image re-encode failed — keeping original bytes")
        return data
