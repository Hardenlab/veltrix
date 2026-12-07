"""URL configuration for the accounts app."""

from django.urls import path

from accounts.views import AccountLoginView, AccountLogoutView, OTPSetupView, OTPVerifyView

app_name = "accounts"

urlpatterns = [
    path("login/", AccountLoginView.as_view(), name="login"),
    path("verifica/", OTPVerifyView.as_view(), name="otp-verify"),
    path("autenticatore/", OTPSetupView.as_view(), name="otp-setup"),
    path("logout/", AccountLogoutView.as_view(), name="logout"),
]
