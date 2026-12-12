import os

from hightab.env import load_env

load_env()
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "hightab.settings")

from django.core.wsgi import get_wsgi_application  # noqa: E402

application = get_wsgi_application()
