#!/usr/bin/env bash
# Encrypted provider-vault integration tests. Requires age and expect.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
command -v age >/dev/null 2>&1 || { echo "SKIP: age unavailable"; exit 0; }
command -v expect >/dev/null 2>&1 || { echo "SKIP: expect unavailable"; exit 0; }
TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEST_ROOT"' EXIT
export HUNT_VAULT_TEST_ROOT="$TEST_ROOT"
export HUNT_VAULT_TEST_MODULE="$ROOT/ai/provider_vault.py"
export HUNT_AI_CONTROLLER="$ROOT/ai/hunt-ai.py"
export HUNT_ROOT="$TEST_ROOT"
export HUNT_VAULT_TEST_SECRET="vault-test-api-key-never-use-real-credentials"
export HUNT_VAULT_TEST_PASSPHRASE="correct-horse-battery-staple"

python3 - "$ROOT" <<'PY'
import importlib.util, os, pathlib, stat, sys
root = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("provider_vault_test", root / "ai" / "provider_vault.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
vault = pathlib.Path(os.environ["HUNT_VAULT_TEST_ROOT"]) / "private" / "ai" / "provider-vault.age"
config_path = vault.parent / "provider.json"
config_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
config_path.parent.chmod(0o700)
config_path.write_text('{"base_url":"http://127.0.0.1:11434/v1","model":"test-model"}', encoding="utf-8")
config_path.chmod(0o600)
assert module.vault_status(vault)["locked"] is True
try:
    module._validate_provider_id("../outside")
except module.ProviderVaultError:
    pass
else:
    raise AssertionError("unsafe provider id accepted")
try:
    module._validate_secret("bad\nsecret")
except module.ProviderVaultError:
    pass
else:
    raise AssertionError("multiline secret accepted")
print("PASS: vault starts locked and rejects unsafe identifiers/secrets")
PY

# Create a vault. age owns the hidden passphrase prompt; HUNT never receives it.
expect -c '
  set timeout 30
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.set_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible",os.environ["HUNT_VAULT_TEST_SECRET"])}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect -re "(?i).*confirm passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/create.log" 2>&1
VAULT="$TEST_ROOT/private/ai/provider-vault.age"
[ -f "$VAULT" ]
[ "$(stat -c '%a' "$VAULT")" = "600" ]
[ "$(stat -c '%a' "$TEST_ROOT/private/ai")" = "700" ]
if grep -q "$HUNT_VAULT_TEST_SECRET" "$VAULT"; then
  echo "FAIL: plaintext API key found in encrypted vault"
  exit 1
fi
echo "PASS: API key is encrypted at rest with private permissions"
# Exercise the real HUNT controller: it must decrypt the local profile only
# after the age passphrase prompt, without reading a plaintext fallback.
expect -c '
  set timeout 30
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("huntai",os.environ["HUNT_AI_CONTROLLER"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); cfg,key=m.load_config(); print("CONTROLLER_KEY="+key)}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/controller.log" 2>&1
grep -q "CONTROLLER_KEY=$HUNT_VAULT_TEST_SECRET" "$TEST_ROOT/controller.log"
echo "PASS: HUNT controller loads the key from the encrypted local vault"


# Correct passphrase returns the expected key only to the test process.
expect -c '
  set timeout 30
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print("VAULT_TEST_VALUE="+m.get_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible"))}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/read.log" 2>&1
grep -q "VAULT_TEST_VALUE=$HUNT_VAULT_TEST_SECRET" "$TEST_ROOT/read.log"
echo "PASS: correct passphrase decrypts the provider-bound credential"

# Wrong passphrase must fail closed.
export HUNT_VAULT_TEST_WRONG="definitely-wrong-passphrase"
BEFORE_WRONG="$(sha256sum "$VAULT")"
if expect -c '
  set timeout 30
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.get_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible")}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_WRONG)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/wrong.log" 2>&1; then
  echo "FAIL: wrong passphrase was accepted"
  exit 1
fi
grep -qi "unlock failed" "$TEST_ROOT/wrong.log"
echo "PASS: wrong passphrase is rejected"
AFTER_WRONG="$(sha256sum "$VAULT")"
[ "$BEFORE_WRONG" = "$AFTER_WRONG" ]
echo "PASS: failed unlock leaves ciphertext unchanged"

# Simulate an age encryption failure during key rotation. The old ciphertext
# must remain intact because replacement happens only after encryption succeeds.
BEFORE_FAILED_WRITE="$(sha256sum "$VAULT")"
if expect -c '
  set timeout 30
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); original=m.subprocess.run; m.subprocess.run=lambda args,**kw: m.subprocess.CompletedProcess(args,1,b"") if args[-1]=="-p" else original(args,**kw); m.set_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible","replacement-test-key")}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/write-failure.log" 2>&1; then
  echo "FAIL: simulated encryption failure was accepted"
  exit 1
fi
grep -qi "age encryption failed" "$TEST_ROOT/write-failure.log"
AFTER_FAILED_WRITE="$(sha256sum "$VAULT")"
[ "$BEFORE_FAILED_WRITE" = "$AFTER_FAILED_WRITE" ]
echo "PASS: failed encryption leaves the prior vault intact"

# Force the atomic rename to fail after age has produced ciphertext. The
# temporary file must be removed and the previous vault must remain intact.
BEFORE_RENAME_FAILURE="$(sha256sum "$VAULT")"
if expect -c '
  set timeout 45
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.os.replace=lambda *a,**kw: (_ for _ in ()).throw(OSError("simulated rename failure")); m.set_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible","rename-failure-key")}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect -re "(?i).*confirm passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/rename-failure.log" 2>&1; then
  echo "FAIL: simulated atomic rename failure was accepted"
  exit 1
fi
grep -qi "could not atomically save encrypted provider vault" "$TEST_ROOT/rename-failure.log"
AFTER_RENAME_FAILURE="$(sha256sum "$VAULT")"
[ "$BEFORE_RENAME_FAILURE" = "$AFTER_RENAME_FAILURE" ]
if compgen -G "$TEST_ROOT/private/ai/provider-vault.*.tmp" >/dev/null; then
  echo "FAIL: temporary vault file remained after failed atomic rename"
  exit 1
fi
echo "PASS: failed atomic rename preserves the old vault and cleans temporary files"

# Interrupt after ciphertext generation but before atomic replacement. The
# finally cleanup must remove the temporary ciphertext and release the lock.
BEFORE_INTERRUPT="$(sha256sum "$VAULT")"
if expect -c '
  set timeout 45
  spawn python3 -c {import importlib.util,os,sys; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.os.replace=lambda *a,**kw: (_ for _ in ()).throw(KeyboardInterrupt()); 
try: m.set_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible","interrupt-test-key")
except KeyboardInterrupt: print("INTERRUPTED"); sys.exit(130)}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect -re "(?i).*confirm passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/interrupt.log" 2>&1; then
  echo "FAIL: simulated interruption did not interrupt the vault write"
  exit 1
fi
grep -q "INTERRUPTED" "$TEST_ROOT/interrupt.log"
AFTER_INTERRUPT="$(sha256sum "$VAULT")"
[ "$BEFORE_INTERRUPT" = "$AFTER_INTERRUPT" ]
if compgen -G "$TEST_ROOT/private/ai/provider-vault.*.tmp" >/dev/null; then
  echo "FAIL: temporary vault file remained after interruption"
  exit 1
fi
echo "PASS: interrupted vault write preserves the prior ciphertext and cleans temporary files"




# Tampering must fail authenticated decryption.
cp "$VAULT" "$TEST_ROOT/good.age"
python3 - "$VAULT" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); data=bytearray(p.read_bytes()); data[-2] = ord("A") if data[-2] != ord("A") else ord("B"); p.write_bytes(data)
PY
if expect -c '
  set timeout 30
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.get_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible")}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/tamper.log" 2>&1; then
  echo "FAIL: tampered ciphertext was accepted"
  exit 1
fi
echo "PASS: tampered ciphertext is rejected"

cp "$TEST_ROOT/good.age" "$VAULT"
# Credential rotation decrypts the old vault, atomically replaces it, and
# removal deletes the encrypted vault only after a successful unlock.
export HUNT_VAULT_TEST_NEW_SECRET="rotated-vault-test-key"
expect -c '
  set timeout 45
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.set_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible",os.environ["HUNT_VAULT_TEST_NEW_SECRET"])}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect -re "(?i).*confirm passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/rotate.log" 2>&1
expect -c '
  set timeout 30
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print("ROTATED="+m.get_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible"))}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/rotated-read.log" 2>&1
grep -q "ROTATED=$HUNT_VAULT_TEST_NEW_SECRET" "$TEST_ROOT/rotated-read.log"
echo "PASS: credential rotation atomically replaces the encrypted value"
python3 - "$ROOT" "$VAULT" <<'PY'
import importlib.util,pathlib,sys
root=pathlib.Path(sys.argv[1]); vault=pathlib.Path(sys.argv[2])
s=importlib.util.spec_from_file_location("v",root/"ai"/"provider_vault.py"); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
assert m.vault_status(vault)["locked"] is True
print("PASS: vault remains locked between operations")
PY

expect -c '
  set timeout 30
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("v",os.environ["HUNT_VAULT_TEST_MODULE"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.remove_provider_credential(os.path.join(os.environ["HUNT_VAULT_TEST_ROOT"],"private","ai","provider-vault.age"),"local_openai_compatible")}
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\r"
  expect eof
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/remove.log" 2>&1
[ ! -e "$VAULT" ]
echo "PASS: credential deletion removes the encrypted vault after unlock"
python3 - "$ROOT" <<'PY'
import importlib.util,json,os,pathlib,sys
root=pathlib.Path(sys.argv[1]); ai=root/"ai"/"hunt-ai.py"
secret=pathlib.Path(os.environ["HUNT_ROOT"])/"private"/"ai"/"provider.secret"
secret.write_text("legacy-plaintext-key",encoding="utf-8"); secret.chmod(0o600)
spec=importlib.util.spec_from_file_location("huntai_legacy",ai); module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
try: module.load_config()
except SystemExit as exc:
    assert "not used for requests" in str(exc)
else: raise AssertionError("controller accepted legacy plaintext credential")
print("PASS: controller refuses plaintext legacy credential fallback")
PY

# Symlinked vaults and unsafe permissions are rejected before age is invoked.
cp "$TEST_ROOT/good.age" "$VAULT"
OUTSIDE="$TEST_ROOT/outside.age"
cp "$VAULT" "$OUTSIDE"
rm "$VAULT"
ln -s "$OUTSIDE" "$VAULT"
python3 - "$ROOT" "$VAULT" <<'PY'
import importlib.util,pathlib,sys
root=pathlib.Path(sys.argv[1]); p=pathlib.Path(sys.argv[2])
s=importlib.util.spec_from_file_location("v",root/"ai"/"provider_vault.py"); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
try: m.vault_status(p)
except m.ProviderVaultError: pass
else: raise AssertionError("symlinked vault accepted")
p.unlink(); p.write_bytes(pathlib.Path(str(p)+".missing").read_bytes() if pathlib.Path(str(p)+".missing").exists() else b"x")
p.chmod(0o644)
try: m.vault_status(p)
except m.ProviderVaultError: pass
else: raise AssertionError("permissive vault accepted")
print("PASS: symlink and permissive vault files are rejected")
linked_parent=pathlib.Path(str(p.parent)+"-link")
linked_parent.symlink_to(p.parent, target_is_directory=True)
try: m.vault_status(linked_parent/"provider-vault.age")
except m.ProviderVaultError: pass
else: raise AssertionError("symlinked parent accepted")
print("PASS: symlinked parent directories are rejected")
PY



# Explicit legacy migration requires MIGRATE, encrypts first, and removes the
# old plaintext file only after the encrypted vault has been saved.
rm -f "$VAULT"
expect -c '
  set timeout 20
  spawn python3 -c {import importlib.util,os; s=importlib.util.spec_from_file_location("huntai",os.environ["HUNT_AI_CONTROLLER"]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.provider_vault_import_legacy()}
  expect {
    -re "Type MIGRATE" {}
    timeout { send_user "FAIL: migration confirmation prompt timed out\\n"; close; wait; exit 90 }
    eof { send_user "FAIL: migration process exited before confirmation\\n"; exit 91 }
  }
  send "MIGRATE\\r"
  expect {
    -re "(?i).*passphrase.*:" {}
    timeout { send_user "FAIL: age passphrase prompt timed out\\n"; close; wait; exit 92 }
    eof { send_user "FAIL: migration exited before passphrase prompt\\n"; exit 93 }
  }
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\\r"
  expect {
    -re "(?i).*confirm passphrase.*:" {}
    timeout { send_user "FAIL: age confirmation prompt timed out\\n"; close; wait; exit 94 }
    eof { send_user "FAIL: migration exited before passphrase confirmation\\n"; exit 95 }
  }
  send "$env(HUNT_VAULT_TEST_PASSPHRASE)\\r"
  expect {
    eof {}
    timeout { send_user "FAIL: migration command did not exit\\n"; close; wait; exit 96 }
  }
  set result [wait]
  exit [lindex $result 3]
' >"$TEST_ROOT/migration.log" 2>&1
[ -f "$VAULT" ]
[ ! -e "$TEST_ROOT/private/ai/provider.secret" ]
[ "$(stat -c '%a' "$VAULT")" = "600" ]
if grep -q "legacy-plaintext-key" "$VAULT"; then
  echo "FAIL: migrated plaintext credential appears in ciphertext"
  exit 1
fi
echo "PASS: explicit legacy migration encrypts before removing plaintext"

echo "HUNT AI encrypted provider vault tests passed"
