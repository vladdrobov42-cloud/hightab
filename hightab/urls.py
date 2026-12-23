from django.conf import settings
from django.contrib import admin
from django.urls import include, path

import hightab.admin_site  # noqa: F401  (redirects admin login to the hardened form)
from club import admin_views as panel
from club import views as club_views
from core.views import healthz
from core.wellknown import cyberpassport_txt, robots_txt, security_txt

# Операционные страницы панели. Объявлены ДО admin.site.urls, иначе Django
# отдаст их admin'у и получит 404. Префикс тот же, поэтому
# AdminGateMiddleware (IP-allowlist + staff + rate limit) действует и здесь.
panel_patterns = (
    [
        path("dashboard/", panel.dashboard, name="dashboard"),
        path("step-up/", panel.step_up, name="step_up"),
        path("calendar/", panel.calendar, name="calendar"),
        path("search/", panel.search, name="search"),
        path("guests/", panel.guests, name="guests"),
        path("guests/<int:pk>/", panel.guest_detail, name="guest"),
        path("booking/<int:pk>/action/", panel.booking_action, name="booking_action"),
        path("export/bookings.csv", panel.export_bookings, name="export"),
        path("security/", panel.security_center, name="security"),
        path("bans/", panel.bans, name="bans"),
        path("bans/new/", panel.manual_ban, name="ban_new"),
        path("bans/<int:pk>/unban/", panel.unban, name="unban"),
    ],
    "ht_admin",
)

# Один источник истины для пути панели: он же уходит в robots.txt.
_PANEL = f"{settings.ADMIN_URL_PREFIX.strip('/')}/"

urlpatterns = [
    path("healthz/", healthz, name="healthz"),
    # RFC 9116 + robots: где сообщать об уязвимостях и что не индексировать.
    path(".well-known/security.txt", security_txt, name="security_txt"),
    path(".well-known/cyberpassport-verification.txt", cyberpassport_txt, name="cyberpassport_txt"),
    path("robots.txt", robots_txt, name="robots_txt"),
    path("", include("club.urls")),
    path("account/", include("accounts.urls")),
    # Django admin живёт на непредсказуемом пути; доступ дополнительно
    # ограничен AdminGateMiddleware (IP-allowlist, staff, лимит запросов).
    path(_PANEL, include(panel_patterns)),
    path(_PANEL, admin.site.urls),
]

handler404 = club_views.not_found
handler500 = club_views.server_error
