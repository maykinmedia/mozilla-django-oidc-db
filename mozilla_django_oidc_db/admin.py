from django import forms
from django.contrib import admin
from django.http import HttpRequest
from django.utils.translation import gettext_lazy as _

from .forms import OIDCProviderForm
from .models import OIDCClient, OIDCProvider

SUPPORTED_SIGN_ALGORITHMS = (
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
)


class OIDCClientAdminForm(forms.ModelForm):
    class Meta:
        model = OIDCClient
        fields = (
            "enabled",
            "oidc_provider",
            "oidc_rp_client_id",
            "oidc_rp_client_secret",
            "oidc_rp_scopes_list",
            "oidc_rp_sign_algo",
            "oidc_rp_idp_sign_key",
            "options",
            "userinfo_claims_source",
            "oidc_keycloak_idp_hint",
        )

    def clean(self):
        cleaned_data = super().clean()

        algorithm = cleaned_data.get("oidc_rp_sign_algo")
        if algorithm and algorithm not in SUPPORTED_SIGN_ALGORITHMS:
            self.add_error(
                "oidc_rp_sign_algo",
                _(
                    "Unsupported OpenID sign algorithm '%(algorithm)s'. "
                    "Supported algorithms: %(supported)s."
                )
                % {
                    "algorithm": algorithm,
                    "supported": ", ".join(SUPPORTED_SIGN_ALGORITHMS),
                },
            )
        elif algorithm and algorithm.startswith(("RS", "ES")):
            provider = cleaned_data.get("oidc_provider")
            jwks_endpoint = provider.oidc_op_jwks_endpoint if provider else ""
            if not cleaned_data.get("oidc_rp_idp_sign_key") and not jwks_endpoint:
                self.add_error(
                    "oidc_rp_sign_algo",
                    _(
                        "%(algorithm)s alg requires Sign key or provider JWKS "
                        "endpoint to be configured."
                    )
                    % {"algorithm": algorithm},
                )

        return cleaned_data


@admin.register(OIDCClient)
class OIDCClientAdmin(admin.ModelAdmin):
    list_display = (
        "identifier",
        "oidc_rp_client_id",
        "enabled",
    )
    search_fields = ("identifier", "oidc_provider__identifier", "oidc_rp_client_id")
    form = OIDCClientAdminForm
    fieldsets = (
        (
            _("Activation"),
            {"fields": ("enabled",)},
        ),
        (
            _("OIDC Provider"),
            {"fields": ("oidc_provider", "check_op_availability")},
        ),
        (
            _("Relying Party settings"),
            {
                "fields": (
                    "oidc_rp_client_id",
                    "oidc_rp_client_secret",
                    "oidc_rp_scopes_list",
                    "oidc_rp_sign_algo",
                    "oidc_rp_idp_sign_key",
                )
            },
        ),
        (_("Custom settings"), {"fields": ("options",)}),
        (
            _("Advanced settings"),
            {
                "fields": (
                    "userinfo_claims_source",
                    "oidc_keycloak_idp_hint",
                ),
                "classes": [
                    "collapse in",
                ],
            },
        ),
    )

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_delete_permission(
        self, request: HttpRequest, obj: OIDCClient | None = None
    ) -> bool:
        return False

    def get_form(self, request, obj=None, change=False, **kwargs):
        form = super().get_form(request, obj, change, **kwargs)

        # The JSON schema for the `options` field needs to be deduced from the instance.
        # django_jsonform field passes the instance to the callable to get the schema
        # if the attribute `instance` is present on the widget instance
        form.base_fields["options"].widget.instance = obj

        return form


@admin.register(OIDCProvider)
class OIDCProviderAdmin(admin.ModelAdmin):
    list_display = ("identifier",)
    search_fields = ("identifier",)
    form = OIDCProviderForm
