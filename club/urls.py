from django.urls import path

from club import views

app_name = "club"

urlpatterns = [
    path("", views.home, name="home"),
    path("about/", views.about, name="about"),
    path("pcs/", views.pcs, name="pcs"),
    path("booking/", views.booking, name="booking"),
    path("booking/<str:code>/", views.booking_detail, name="booking_detail"),
    path("booking/<str:code>/cancel/", views.booking_cancel, name="booking_cancel"),
    path("api/slots/", views.api_slots, name="api_slots"),
    path("contacts/", views.contacts, name="contacts"),
    path("news/", views.news_list, name="news"),
    path("security-policy/", views.security_policy, name="security_policy"),
]
