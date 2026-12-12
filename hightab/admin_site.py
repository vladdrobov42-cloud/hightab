"""Make the Django admin login page redirect to the hardened admin login."""
from django.contrib import admin


class _AdminSite(admin.AdminSite):
    def login(self, request, extra_context=None):
        from django.shortcuts import redirect

        return redirect(f"/account/admin-login/?next={request.get_full_path()}")


# Re-use the default site instance but override the login view.
admin.site.login = _AdminSite().login
