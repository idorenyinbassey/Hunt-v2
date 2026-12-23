#!/usr/bin/env bash
# Offline tests for secure, persistent Hybrid routing preference state.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT" <<'PY'
import importlib.util
import os
import pathlib
import sys
import tempfile

root = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("routing_preferences_test", root / "ai" / "routing_preferences.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

with tempfile.TemporaryDirectory() as temp:
    state = pathlib.Path(temp) / "private" / "ai" / "routing-preference.json"
    assert module.load_preference(state) == "auto"
    for preference in ("local", "cloud", "auto"):
        assert module.save_preference(state, preference) == preference
        assert module.load_preference(state) == preference
        assert state.stat().st_mode & 0o777 == 0o600
        assert state.parent.stat().st_mode & 0o777 == 0o700

    for invalid in ("", "AUTO", "remote", None, 1):
        try:
            module.save_preference(state, invalid)
        except module.RoutingPreferenceError:
            pass
        else:
            raise AssertionError(f"invalid preference accepted: {invalid!r}")

    state.write_text('{"version":2,"preference":"cloud"}', encoding="utf-8")
    os.chmod(state, 0o600)
    try:
        module.load_preference(state)
    except module.RoutingPreferenceError:
        pass
    else:
        raise AssertionError("unsupported schema version accepted")

    state.unlink()
    state.symlink_to(pathlib.Path(temp) / "outside.json")
    try:
        module.load_preference(state)
    except module.RoutingPreferenceError:
        pass
    else:
        raise AssertionError("symlinked preference file accepted")

print("HUNT AI routing preference security tests passed")
PY
