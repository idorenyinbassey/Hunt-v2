"""Ephemeral cloud credential lease for an explicitly approved request.

This module performs no network I/O and does not enable cloud inference.
Callers must complete the exact evidence preview and SEND confirmation before
opening a lease, and must keep the lease alive only around one provider request.
"""
from contextlib import contextmanager

from provider_policy import ProviderPolicyError, require_cloud_opt_in
from provider_profiles import CLOUD_PROVIDERS, ProviderProfileError, get_cloud_profile
from provider_vault import ProviderVaultError, get_provider_credential


class ProviderRuntimeError(ValueError):
    """Raised when a cloud credential lease cannot be safely established."""


class CloudCredentialLease:
    """Short-lived auth header container; repr never includes credential data."""

    __slots__ = ("profile", "_headers", "_closed")

    def __init__(self, profile, api_key):
        self.profile = dict(profile)
        self._headers = {"Authorization": "Bearer " + api_key}
        self._closed = False

    @property
    def headers(self):
        if self._closed:
            raise ProviderRuntimeError("cloud credential lease is closed")
        return self._headers

    def close(self):
        if not self._closed:
            self._headers.clear()
            self._closed = True

    def __repr__(self):
        return "CloudCredentialLease(provider_id={!r}, closed={!r})".format(
            self.profile.get("provider_id"), self._closed
        )


@contextmanager
def cloud_credential_lease(config, profile_path, vault_path, send_confirmed=False):
    """Unlock one provider key only after consent and per-request SEND approval.

    The yielded lease contains non-secret fixed profile metadata and an
    Authorization header. Do not copy the header, persist it, log it, put it in
    argv/environment, or retain request objects after leaving this context.
    The caller owns transport lifetime and must close/drop all request objects
    before the context exits. This helper itself never performs network I/O.
    """
    try:
        require_cloud_opt_in(config)
    except ProviderPolicyError as exc:
        raise ProviderRuntimeError("explicit cloud consent is required") from exc

    if send_confirmed is not True:
        raise ProviderRuntimeError("per-request SEND confirmation is required")

    provider_id = config.get("provider")
    model = config.get("model")
    try:
        profile = get_cloud_profile(profile_path, provider_id)
    except (ProviderProfileError, TypeError) as exc:
        raise ProviderRuntimeError("selected cloud provider profile is unavailable or unsafe") from exc

    if (profile.get("provider_id") != provider_id
            or profile.get("mode") != "cloud"
            or profile.get("model") != model
            or provider_id not in CLOUD_PROVIDERS
            or profile.get("adapter") != CLOUD_PROVIDERS[provider_id]["adapter"]
            or config.get("adapter", "openai_compatible") != profile.get("adapter")):
        raise ProviderRuntimeError("cloud provider configuration does not match its saved profile")

    try:
        api_key = get_provider_credential(vault_path, provider_id)
    except ProviderVaultError as exc:
        raise ProviderRuntimeError("encrypted cloud credential is unavailable or vault unlock failed") from exc

    if not isinstance(api_key, str) or not api_key.strip():
        api_key = None
        raise ProviderRuntimeError("encrypted cloud credential is invalid")

    lease = CloudCredentialLease(profile, api_key)
    api_key = None
    try:
        yield lease
    finally:
        lease.close()
