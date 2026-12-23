#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT/ai" <<'PY'
import pathlib
import sys
import tempfile

sys.path.insert(0, sys.argv[1])
import provider_runtime as runtime
from provider_profiles import save_cloud_profile
from provider_runtime import ProviderRuntimeError, cloud_credential_lease

with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    profiles = root / "private" / "ai" / "provider-profiles.json"
    vault = root / "private" / "ai" / "provider-cloud-vault.age"
    save_cloud_profile(profiles, "groq", "llama-3.3-70b-versatile")
    save_cloud_profile(profiles, "gemini", "gemini-2.5-flash")
    config = {
        "mode": "cloud",
        "provider": "groq",
        "model": "llama-3.3-70b-versatile",
        "cloud_opt_in": True,
        "consent_version": "1",
    }

    calls = []
    def fake_credential(path, provider_id):
        calls.append((path, provider_id))
        return "TEST_EPHEMERAL_KEY"
    runtime.get_provider_credential = fake_credential

    # Consent and SEND must be established before vault access.
    for bad_config, send in (
        ({**config, "cloud_opt_in": False}, True),
        ({**config, "consent_version": "old"}, True),
        (config, False),
        (config, "SEND"),
        (config, 1),
    ):
        try:
            with cloud_credential_lease(bad_config, profiles, vault, send):
                raise AssertionError("lease unexpectedly opened")
        except ProviderRuntimeError:
            pass
    assert calls == [], "vault must not be accessed before consent and exact SEND"

    # Profile/model mismatch and missing credentials fail closed.
    for bad_config in ({**config, "model": "different-model"},
                       {**config, "provider": "openrouter"},
                       {**config, "provider": "gemini", "model": "gemini-2.5-flash",
                        "adapter": "openai_compatible"},
                       {**config, "adapter": "google_gemini"}):
        try:
            with cloud_credential_lease(bad_config, profiles, vault, True):
                raise AssertionError("mismatched profile unexpectedly accepted")
        except ProviderRuntimeError:
            pass
    assert calls == [], "profile mismatch must be rejected before vault access"

    runtime.get_provider_credential = lambda *_: (_ for _ in ()).throw(
        runtime.ProviderVaultError("locked")
    )
    try:
        with cloud_credential_lease(config, profiles, vault, True):
            raise AssertionError("locked vault unexpectedly accepted")
    except ProviderRuntimeError:
        pass

    runtime.get_provider_credential = fake_credential
    with cloud_credential_lease(config, profiles, vault, True) as lease:
        assert lease.profile["base_url"] == "https://api.groq.com/openai/v1"
        assert lease.headers == {"Authorization": "Bearer TEST_EPHEMERAL_KEY"}
        assert "TEST_EPHEMERAL_KEY" not in repr(lease)
    assert lease._closed is True
    assert lease._headers == {}
    try:
        _ = lease.headers
    except ProviderRuntimeError:
        pass
    else:
        raise AssertionError("closed lease exposed credentials")

    gemini_config = {**config, "provider": "gemini", "model": "gemini-2.5-flash",
                     "adapter": "google_gemini"}
    with cloud_credential_lease(gemini_config, profiles, vault, True) as gemini_lease:
        assert gemini_lease.profile["adapter"] == "google_gemini"
        assert gemini_lease.profile["base_url"] == "https://generativelanguage.googleapis.com/v1beta"
        assert gemini_lease.headers == {"Authorization": "Bearer TEST_EPHEMERAL_KEY"}

    # The lease module never writes credentials to the profile registry.
    text = profiles.read_text(encoding="utf-8")
    assert "TEST_EPHEMERAL_KEY" not in text
    assert not vault.exists()

print("HUNT AI ephemeral provider runtime tests passed")
PY
