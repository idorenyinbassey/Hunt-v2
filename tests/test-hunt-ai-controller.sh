#!/usr/bin/env bash
# Offline tests for HUNT AI's scope, session, provider and exact-host boundaries.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export HUNT_ROOT="$TMP"
export HUNT_SCOPE_FILE="$TMP/scope.txt"
printf '%s\n' 'app.example.com' '*.wild.example.net' > "$HUNT_SCOPE_FILE"

python3 - "$ROOT/ai/hunt-ai.py" "$TMP" <<'PY'
import importlib.util, pathlib, sys, urllib.error, os, time, pty, select, json
script, tmp = sys.argv[1:]
spec = importlib.util.spec_from_file_location("hunt_ai", script)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.ROOT = pathlib.Path(tmp)
module.AI_DIR = pathlib.Path(tmp) / "private" / "ai"
module.PLANS = module.AI_DIR / "plans"
module.AUDIT = module.AI_DIR / "audit.jsonl"
module.CONFIG = module.AI_DIR / "provider.json"
module.KEY_FILE = module.AI_DIR / "provider.key"
module.AI_DIR.mkdir(parents=True)
module.CONFIG.write_text('{"base_url":"http://127.0.0.1:11434/v1","model":"test-model"}', encoding="utf-8")
module.CONFIG.chmod(0o600)
assert module.load_config() == (
    {"base_url":"http://127.0.0.1:11434/v1","model":"test-model"},
    "",
)
module.VAULT_FILE.write_text("encrypted-placeholder", encoding="utf-8")
try:
    module._ensure_no_stale_vault_for_no_key("")
except SystemExit as exc:
    assert "provider-vault-clear" in str(exc)
else:
    raise AssertionError("no-key configure silently retained an encrypted API key")
module._ensure_no_stale_vault_for_no_key("replacement-key")
module.VAULT_FILE.unlink()
module.SECRET_FILE.write_text("legacy-plaintext-placeholder", encoding="utf-8")
module.SECRET_FILE.chmod(0o600)
try:
    module._ensure_no_stale_vault_for_no_key("")
except SystemExit as exc:
    assert "provider-key-clear" in str(exc)
else:
    raise AssertionError("no-key configure silently retained a legacy plaintext key")
module.SECRET_FILE.unlink()
module.CONFIG.write_text('{"base_url":"http://127.0.0.1:11434/v1","model":"test-model","api_key":"test-key"}', encoding="utf-8")
module.CONFIG.chmod(0o600)
try:
    module.load_config()
except SystemExit as exc:
    assert "Legacy inline provider key is not used" in str(exc)
else:
    raise AssertionError("plaintext inline provider key was accepted")
module.CONFIG.write_text('{"base_url":[],"model":"test-model","api_key":"test-key"}', encoding="utf-8")
module.CONFIG.chmod(0o600)
try:
    module.load_config()
except SystemExit:
    pass
else:
    raise AssertionError("invalid provider config schema was accepted")
module.CONFIG.write_text('{"base_url":"https://api.example.test/v1","model":"test-model"}', encoding="utf-8")
module.CONFIG.chmod(0o600)
module.KEY_FILE.write_text("stale-key", encoding="utf-8")
try:
    module.load_config()
except SystemExit:
    pass
else:
    raise AssertionError("legacy split provider key was accepted")

module.scope_check("app.example.com")
module.scope_check("child.wild.example.net")
for host in ("outside.example.net", "wild.example.net", "app.example.com.evil.test"):
    try:
        module.scope_check(host)
    except SystemExit:
        pass
    else:
        raise AssertionError(f"out-of-scope host passed: {host}")

assert module.normalize_target_host("https://APP.example.com/") == "app.example.com"
for target in ("https://app.example.com/path", "https://u:p@app.example.com", "app.example.com?q=x", "https://bad..example.com", "https://-bad.example.com", "https://example.com..", "https://[::1]/", "https://bad..wild.example.net", "https://-bad.wild.example.net"):
    try:
        module.normalize_target_host(target)
    except SystemExit:
        pass
    else:
        raise AssertionError(f"unsafe target accepted: {target}")

context = {"available_actions": [
    {"module": "xsstrike", "auth": False},
    {"module": "dalfox", "auth": False},
    {"module": "sstimap", "auth": False},
]}
for mod in ("xsstrike", "dalfox", "sstimap"):
    plan = module.validate_plan({"summary": "ok", "actions": [
        {"module": mod, "auth": False, "reason": "safe reason"}
    ]}, context)
    assert plan["actions"][0]["module"] == mod

for proposal in (
    {"summary": "bad", "actions": [{"module": "shell", "auth": False}]},
    {"summary": "bad", "actions": [{"module": "recon", "auth": False}]},
    {"summary": "bad", "actions": [{"module": "xsstrike", "auth": True}]},
    {"summary": "bad", "actions": [{"module": "xsstrike", "auth": "yes"}]},
    {"summary": "bad", "actions": [{"module": "xsstrike", "auth": False}] * 4},
):
    try:
        module.validate_plan(proposal, context)
    except SystemExit:
        pass
    else:
        raise AssertionError("unsafe model plan was accepted")

clean = module.validate_plan({"summary": "line\x1b[2Jbreak", "actions": [
    {"module": "xsstrike", "auth": False, "reason": "ok\x1b[31mred"}
]}, context)
assert "\x1b" not in clean["summary"] + clean["actions"][0]["reason"]

# Strict response schema rejects extra fields, duplicates and oversized text.
valid_action = {"module": "xsstrike", "auth": False, "reason": "bounded reason"}
for proposal in (
    {"summary": "ok", "actions": [], "authorization": True},
    {"summary": "ok", "actions": [{"module": "xsstrike", "auth": False,
                                    "reason": "ok", "command": "bash"}]},
    {"summary": "ok", "actions": [valid_action, valid_action]},
    {"summary": "x" * 1501, "actions": []},
    {"summary": "ok", "actions": [{"module": "xsstrike", "auth": False,
                                    "reason": "x" * 501}]},
):
    try:
        module.validate_plan(proposal, context)
    except SystemExit:
        pass
    else:
        raise AssertionError("nonconforming advisory response schema was accepted")

analysis_context = {"analysis_only": True, "available_actions": []}
try:
    module.validate_plan({"summary": "analysis", "actions": [valid_action]},
                         analysis_context)
except SystemExit:
    pass
else:
    raise AssertionError("analysis-only response proposed an executable action")
assert module.validate_plan({"summary": "analysis", "actions": []},
                            analysis_context) == {"summary": "analysis", "actions": []}


urls = pathlib.Path(tmp) / "urls.txt"
urls.write_text(
    "https://app.example.com/a\n"
    "https://other.example.com/b\n"
    "http://app.example.com/insecure\n"
    "https://user:pass@app.example.com/private\n"
    "https://app.example.com:bad/invalid\n"
    "https://app.example.com:8443/custom-port\n",
    encoding="utf-8",
)
assert module.filter_target_urls(urls, "app.example.com") == [
    "https://app.example.com/a", "http://app.example.com/insecure"
]
assert module.filter_target_urls(urls, "app.example.com", require_https=True) == [
    "https://app.example.com/a"
]

urls.write_text(
    "https://app.example.com/page\n"
    "https://app.example.com/search?q=school\n"
    "https://other.example.com/search?q=outside\n"
    "http://app.example.com/find?term=test\n",
    encoding="utf-8",
)
assert module.filter_sstimap_urls(urls, "app.example.com") == [
    "https://app.example.com/search?q=school",
    "http://app.example.com/find?term=test",
]
assert module.filter_sstimap_urls(urls, "app.example.com", require_https=True) == [
    "https://app.example.com/search?q=school"
]

workspace = pathlib.Path(tmp) / "targets" / "private-workspace" / "recon"
workspace.mkdir(parents=True)
(workspace / "gf_xss.txt").write_text("https://app.example.com/search?q=x\n", encoding="utf-8")
(workspace / "urls.txt").write_text("https://app.example.com/page\n", encoding="utf-8")
test_home = pathlib.Path(tmp) / "home"
os.environ["HOME"] = str(test_home)
os.environ.pop("XSSTRIKE_PATH", None)
provider_context = module.context_for("private-workspace", "app.example.com", False)
assert provider_context["target_hostname"] == "app.example.com"
assert set(provider_context) == {
    "target_hostname", "recon_file_line_counts", "workspace_context",
    "sstimap_candidate_counts", "available_actions",
}
assert provider_context["workspace_context"]["workspace_directory_present"] is True
assert provider_context["workspace_context"]["recon_directory_present"] is True
assert provider_context["workspace_context"]["scope_check_passed_for_selected_host"] is True
assert provider_context["workspace_context"]["written_authorization_verified"] is False
assert provider_context["workspace_context"]["session_metadata"]["decrypted_or_raw_session_data_included"] is False
assert provider_context["workspace_context"]["recon_file_summaries"]["urls.txt"]["exact_host_url_count"] == 1
assert "private-workspace" not in str(provider_context)
assert "authenticated_testing_requested" not in provider_context
assert "saved_session_present" not in provider_context
assert "https://app.example.com/search?q=x" not in str(provider_context)
assert "https://app.example.com/page" not in str(provider_context)
assert not any(x["module"] == "xsstrike" for x in provider_context["available_actions"]), "XSStrike offered without an installed script"
xs_script = test_home / "XSStrike" / "xsstrike.py"
xs_script.parent.mkdir(parents=True)
xs_script.write_text("# XSStrike test stub\n", encoding="utf-8")
provider_context = module.context_for("private-workspace", "app.example.com", False)
assert any(x["module"] == "xsstrike" for x in provider_context["available_actions"]), "installed XSStrike was not offered"
os.environ["XSSTRIKE_PATH"] = str(xs_script)

sstimap_script = test_home / "SSTImap" / "sstimap.py"
sstimap_script.parent.mkdir(parents=True)
sstimap_script.write_text("# SSTimap test stub\n", encoding="utf-8")
os.environ["SSTIMAP_PATH"] = str(sstimap_script)

provider_context = module.context_for("private-workspace", "app.example.com", False)
assert not any(
    x["module"] == "sstimap"
    for x in provider_context["available_actions"]
), "SSTimap offered for URLs without query parameters"
assert provider_context["sstimap_candidate_counts"]["unauthenticated"] == 0

(workspace / "urls.txt").write_text(
    "https://app.example.com/page\n"
    "https://app.example.com/search?q=test\n",
    encoding="utf-8",
)
provider_context = module.context_for("private-workspace", "app.example.com", False)
assert any(
    x["module"] == "sstimap" and not x["auth"]
    for x in provider_context["available_actions"]
), "SSTimap was not offered when a query candidate exists"
assert provider_context["sstimap_candidate_counts"]["unauthenticated"] == 1

data = pathlib.Path(tmp) / "private" / "sessions" / "data" / "app.age"
meta = pathlib.Path(tmp) / "private" / "sessions" / "metadata" / "app.meta"
data.parent.mkdir(parents=True)
meta.parent.mkdir(parents=True)
data.write_bytes(b"encrypted-placeholder")
meta.write_text("label=app\nhost=app.example.com\npayload_version=1\n", encoding="utf-8")
assert module.session_exists("app", "app.example.com")
assert not module.session_exists("app", "other.example.com")
meta.write_text("label=app\n", encoding="utf-8")
assert not module.session_exists("app", "app.example.com")
meta.unlink()
meta.write_text("label=app\nhost=app.example.com\n", encoding="utf-8")
data.write_bytes(b"")
assert not module.session_exists("app", "app.example.com")
data.unlink()

try:
    module.NoRedirect().redirect_request(type("Request", (), {"full_url": "https://provider.test/v1/chat/completions"})(), None, 302, "Found", {}, "https://evil.test/")
except urllib.error.HTTPError:
    pass
else:
    raise AssertionError("provider redirect was not rejected")

class FakeResponse:
    def __init__(self, chunks):
        self.chunks = iter(chunks)
    def read1(self, size):
        return next(self.chunks, b"")
class FakeSocket:
    def __init__(self):
        self.timeouts = []
    def settimeout(self, value):
        self.timeouts.append(value)
fake_socket = FakeSocket()
assert module.read_bounded_response(FakeResponse([b"one", b"two"]), time.monotonic() + 1, socket_obj=fake_socket) == b"onetwo"
assert len(fake_socket.timeouts) == 3 and all(0 < value <= 1 for value in fake_socket.timeouts)
assert fake_socket.timeouts[0] >= fake_socket.timeouts[-1]
try:
    module.read_bounded_response(FakeResponse([b"1234"]), time.monotonic() + 1, max_bytes=3)
except ValueError:
    pass
else:
    raise AssertionError("oversized provider response was accepted")
class SlowResponse:
    def read1(self, size):
        time.sleep(0.03)
        return b"x"
try:
    module.read_bounded_response(SlowResponse(), time.monotonic() + 0.05, max_bytes=1000)
except TimeoutError:
    pass
else:
    raise AssertionError("provider overall deadline was not enforced")

custom_stop = pathlib.Path(tmp) / "custom-stop"
os.environ["HUNT_STOP_FILE"] = str(custom_stop)
os.environ["BASH_ENV"] = "/tmp/should-not-be-forwarded"
os.environ["PYTHONPATH"] = "/tmp/should-not-be-forwarded"
child_env = module.module_environment()
assert "BASH_ENV" not in child_env and "PYTHONPATH" not in child_env
assert child_env["PATH"] == os.environ["PATH"]
assert child_env["HUNT_STOP_FILE"] == str(custom_stop)
assert child_env["XSSTRIKE_PATH"] == str(xs_script)
assert module.configured_stop_file() == custom_stop

# A fake Bash placed first in PATH must never intercept approved execution.
trusted_bash = module.trusted_bash_path()
assert os.path.isabs(trusted_bash) and os.access(trusted_bash, os.X_OK)

fake_bin = pathlib.Path(tmp) / "fake-bin"
fake_bin.mkdir()
hijack_marker = pathlib.Path(tmp) / "fake-bash-was-run"
fake_bash = fake_bin / "bash"
fake_bash.write_text(
    "#!/bin/sh\n"
    f"printf 'hijacked' > {str(hijack_marker)!r}\n"
    "exit 99\n",
    encoding="utf-8",
)
fake_bash.chmod(0o700)

hijack_env = dict(child_env)
hijack_env["PATH"] = str(fake_bin)
assert module.run_with_stop(
    [trusted_bash, "-c", "exit 0"], hijack_env
) == 0
assert not hijack_marker.exists(), "fake Bash was executed despite trusted absolute path"

try:
    module.run_with_stop(["bash", "-c", "exit 0"], child_env)
except SystemExit:
    pass
else:
    raise AssertionError("relative executable path was accepted")

env_probe = pathlib.Path(tmp) / "child-environment.json"
probe_code = "import json,os,sys; json.dump(sorted(os.environ), open(sys.argv[1], 'w'))"
assert module.run_with_stop([sys.executable, "-c", probe_code, str(env_probe)], child_env) == 0
child_keys = json.loads(env_probe.read_text(encoding="utf-8"))
assert "BASH_ENV" not in child_keys and "PYTHONPATH" not in child_keys
assert "XSSTRIKE_PATH" in child_keys and "HUNT_STOP_FILE" in child_keys
assert module.run_with_stop([sys.executable, "-c", "pass"], child_env) == 0
stopper = os.fork()
if stopper == 0:
    time.sleep(0.4)
    custom_stop.write_text("STOP", encoding="utf-8")
    os._exit(0)
stop_code = module.run_with_stop([sys.executable, "-c", "import time; time.sleep(15)"], child_env)
os.waitpid(stopper, 0)
assert stop_code != 0, "configured STOP file did not interrupt a running child process"
custom_stop.unlink()

# Ctrl+C must also reap a child that deliberately ignores SIGINT.
interrupt_pid_file = pathlib.Path(tmp) / "interrupt-child.pid"
original_sleep = time.sleep
interrupt_triggered = [False]
def trigger_keyboard_interrupt(seconds):
    if not interrupt_pid_file.exists():
        original_sleep(0.02)
        return
    if not interrupt_triggered[0]:
        interrupt_triggered[0] = True
        raise KeyboardInterrupt
    original_sleep(seconds)
time.sleep = trigger_keyboard_interrupt
try:
    try:
        module.run_with_stop([
            sys.executable, "-c",
            "import os,signal,sys,time; signal.signal(signal.SIGINT, signal.SIG_IGN); "
            "open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(30)",
            str(interrupt_pid_file),
        ], child_env)
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("Ctrl+C was not propagated to the caller")
finally:
    time.sleep = original_sleep
assert interrupt_triggered[0] and interrupt_pid_file.exists()
interrupt_child_pid = int(interrupt_pid_file.read_text(encoding="utf-8"))
try:
    os.kill(interrupt_child_pid, 0)
except ProcessLookupError:
    pass
else:
    raise AssertionError("Ctrl+C left a child scanner running after controller exit")

pty_pid, pty_fd = pty.fork()
if pty_pid == 0:
    try:
        rc = module.run_with_stop(
            [sys.executable, "-c", "print('HUNT_PROMPT_READY', flush=True); input(); print('HUNT_PROMPT_DONE', flush=True)"],
            child_env,
        )
        os._exit(rc)
    except BaseException as exc:
        os.write(2, (str(exc) + "\n").encode())
        os._exit(1)

pty_output = b""
deadline = time.monotonic() + 8
while b"HUNT_PROMPT_READY" not in pty_output and time.monotonic() < deadline:
    readable, _, _ = select.select([pty_fd], [], [], 0.25)
    if readable:
        try:
            pty_output += os.read(pty_fd, 4096)
        except OSError:
            break
assert b"HUNT_PROMPT_READY" in pty_output, "approved module did not reach its interactive prompt"
os.write(pty_fd, b"approve\n")
pty_status = None
deadline = time.monotonic() + 8
while pty_status is None and time.monotonic() < deadline:
    waited, status = os.waitpid(pty_pid, os.WNOHANG)
    if waited == pty_pid:
        pty_status = status
        break
    readable, _, _ = select.select([pty_fd], [], [], 0.25)
    if readable:
        try:
            pty_output += os.read(pty_fd, 4096)
        except OSError:
            break
if pty_status is None:
    os.kill(pty_pid, 9)
    _, pty_status = os.waitpid(pty_pid, 0)
while True:
    readable, _, _ = select.select([pty_fd], [], [], 0)
    if not readable:
        break
    try:
        pty_output += os.read(pty_fd, 4096)
    except OSError:
        break
assert os.WIFEXITED(pty_status) and os.WEXITSTATUS(pty_status) == 0, "interactive child did not exit cleanly"
assert b"HUNT_PROMPT_DONE" in pty_output, "terminal foreground was not restored after module prompt"

module.validate_label("app.example.com")
for label in ("../escape", "/tmp/x", "bad label"):
    try:
        module.validate_label(label)
    except SystemExit:
        pass
    else:
        raise AssertionError("unsafe label was accepted")
print("HUNT AI security-boundary tests passed.")
PY
echo "test-hunt-ai-controller.sh: PASS"
