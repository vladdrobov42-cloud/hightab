from django.urls import path

from accounts import mfa_views, views

app_name = "accounts"

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("register/", views.register_view, name="register"),
    path("logout/", views.logout_view, name="logout"),
    path("", views.account_view, name="account"),
    path("admin-login/", views.admin_login_view, name="admin_login"),
    path("admin-logout/", views.admin_logout_view, name="admin_logout"),

    # ---- multi-factor authentication --------------------------------
    path("security/", mfa_views.mfa_overview, name="mfa"),
    path("security/password/", mfa_views.password_change, name="password_change"),
    path("security/totp/setup/", mfa_views.totp_setup, name="totp_setup"),
    path("security/totp/disable/", mfa_views.totp_disable, name="totp_disable"),
    path("security/recovery-codes/", mfa_views.recovery_codes_regenerate,
         name="recovery_codes"),
    path("security/sessions/revoke-all/", mfa_views.sessions_revoke_all,
         name="sessions_revoke_all"),
    path("security/sessions/<int:pk>/revoke/", mfa_views.session_revoke,
         name="session_revoke"),

    # ---- passkeys / WebAuthn ---------------------------------------
    path("security/passkey/add/", mfa_views.passkey_register, name="passkey_add"),
    path("security/passkey/register-options/", mfa_views.passkey_register_options,
         name="passkey_register_options"),
    path("security/passkey/register-verify/", mfa_views.passkey_register_verify,
         name="passkey_register_verify"),
    path("security/passkey/<int:pk>/delete/", mfa_views.passkey_delete,
         name="passkey_delete"),
    path("mfa/challenge/", mfa_views.mfa_challenge_view, name="mfa_challenge"),
    path("mfa/passkey/options/", mfa_views.passkey_login_options,
         name="passkey_login_options"),
    path("mfa/passkey/verify/", mfa_views.passkey_login_verify,
         name="passkey_login_verify"),
]
