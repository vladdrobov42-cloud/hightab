"""Subresource Integrity (SRI) template helpers.

``{% sri 'js/site.js' %}`` returns ``integrity="sha384-..."`` computed from
the served static file, so a tampered CDN / proxy cannot inject JS or CSS.
"""
from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from django import template
from django.utils.html import format_html
from django.conf import settings
from django.contrib.staticfiles import finders

register = template.Library()
_CACHE: dict[str, str] = {}


@register.simple_tag
def sri(path: str) -> str:
    """Return an ``integrity="sha384-..."`` attribute for a static asset."""
    key = str(path)
    cached = _CACHE.get(key)
    if cached:
        return cached
    resolved = finders.find(key)
    if not resolved:
        return ""
    file = Path(resolved)
    digest = base64.b64encode(hashlib.sha384(file.read_bytes()).digest()).decode("ascii")
    value = format_html('integrity="{}"', f"sha384-{digest}")
    _CACHE[key] = value
    return value
