#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT" <<'PY'
import importlib.util
import os
import pathlib
import stat
import sys
import tempfile

root = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("provider_secrets_test", root / "ai" / "provider_secrets.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

with tempfile.TemporaryDirectory() as temp:
    secret_path = pathlib.Path(temp) / "private" / "ai" / "provider.secret"
    module.write_provider_secret(secret_path, "test-secret-value")
    assert module.read_provider_secret(secret_path) == "test-secret-value"
    assert stat.S_IMODE(secret_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(secret_path.parent.stat().st_mode) == 0o700
    assert module.provider_secret_configured(secret_path)
    for invalid in ("", "  ", "line1\nline2", "nul\x00byte", "x" * 8193):
        try:
            module.write_provider_secret(secret_path, invalid)
        except module.ProviderSecretError:
            pass
        else:
            raise AssertionError("invalid secret accepted")
    secret_path.chmod(0o644)
    try:
        module.read_provider_secret(secret_path)
    except module.ProviderSecretError:
        pass
    else:
        raise AssertionError("over-permissive secret file accepted")
    secret_path.chmod(0o600)
    module.clear_provider_secret(secret_path)
    assert not module.provider_secret_configured(secret_path)

    outside = pathlib.Path(temp) / "outside"
    outside.write_text("must-not-follow")
    link = pathlib.Path(temp) / "private" / "ai" / "provider.secret"
    link.symlink_to(outside)
    try:
        module.read_provider_secret(link)
    except module.ProviderSecretError:
        pass
    else:
        raise AssertionError("secret symlink accepted")
    assert outside.read_text() == "must-not-follow"

    linked_parent = pathlib.Path(temp) / "linked-parent"
    linked_parent.symlink_to(pathlib.Path(temp) / "private", target_is_directory=True)
    try:
        module.write_provider_secret(linked_parent / "ai" / "provider.secret", "blocked")
    except module.ProviderSecretError:
        pass
    else:
        raise AssertionError("symlinked parent directory accepted")

print("HUNT AI provider secret storage tests passed")
PY
