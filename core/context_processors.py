from django.conf import settings


def site_context(request):
    return {
        "SUPPORT_EMAIL": settings.SUPPORT_EMAIL,
        "SUPPORT_PHONE": settings.SUPPORT_PHONE,
        "SUPPORT_PHONE_TEL": "".join(ch for ch in settings.SUPPORT_PHONE if ch.isdigit() or ch == "+"),
    }
