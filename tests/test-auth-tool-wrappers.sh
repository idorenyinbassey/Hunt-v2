#!/usr/bin/env bash
# Fake-binary auth regression coverage. Written for Termux execution; not run by authoring environment.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
HOST=auth-tools.example.test
COOKIE='sessionid=auth-regression-42; csrftoken=csrf-regression-84'
TMP="$(mktemp -d)"; BIN="$TMP/bin"; mkdir -p "$BIN"
LABELS=""
cleanup() {
  rm -rf "$TMP"
  for label in $LABELS; do
    rm -rf "$ROOT/targets/$label" "$ROOT/runs/$label"
    rm -f "$ROOT/private/sessions/data/$label.age" "$ROOT/private/sessions/metadata/$label.meta"
  done
}
trap cleanup EXIT
export FAKE_AGE_STORE="$TMP/age-store"
cat > "$BIN/age" <<'AGE'
#!/usr/bin/env bash
out=""; decrypt=0
while [ "$#" -gt 0 ]; do
  case "$1" in -d) decrypt=1; shift ;; -o) out="$2"; shift 2 ;; *) shift ;; esac
done
if [ "$decrypt" -eq 1 ]; then [ -s "$FAKE_AGE_STORE" ] || exit 1; cat "$FAKE_AGE_STORE"; exit 0; fi
[ -n "$out" ] || exit 1
cat > "$FAKE_AGE_STORE"
printf fake-age-ciphertext > "$out"
AGE
chmod 700 "$BIN/age"
cat > "$BIN/dalfox" <<'DALFOX'
#!/usr/bin/env bash
printf '%s\0' "$@" > "$TOOL_ARGV"
if [[ " $* " == *" --help "* ]]; then echo '--cookie-from-raw FILE'; exit 0; fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = --cookie-from-raw ]; then cp "$2" "$TOOL_CAPTURE"; break; fi
  shift
done
: > "$TOOL_RAN"
DALFOX
chmod 700 "$BIN/dalfox"
cat > "$TMP/fake-python-tool.py" <<'PY'
import os, pathlib, sys
pathlib.Path(os.environ["TOOL_ARGV"]).write_bytes(b"\0".join(x.encode() for x in sys.argv)+b"\0")
pathlib.Path(os.environ["TOOL_RAN"]).write_text("ran")
pathlib.Path(os.environ["TOOL_PROC"]).write_bytes(pathlib.Path("/proc/self/cmdline").read_bytes())
args=sys.argv[1:]
for i,a in enumerate(args):
    if a in ("--live-cookies","--cookie","-C","--headers") and i+1<len(args):
        v=args[i+1]
        if a=="--live-cookies": pathlib.Path(os.environ["TOOL_CAPTURE"]).write_bytes(pathlib.Path(v).read_bytes())
        else: pathlib.Path(os.environ["TOOL_CAPTURE"]).write_text(v)
        break
    if a.startswith("--live-cookies="):
        pathlib.Path(os.environ["TOOL_CAPTURE"]).write_bytes(pathlib.Path(a.split("=",1)[1]).read_bytes()); break
PY
cat > "$BIN/curl" <<'CURL'
#!/usr/bin/env bash
printf '%s\0' "$@" > "$TOOL_ARGV"
for arg in "$@"; do case "$arg" in @*) cp "\${arg#@}" "$TOOL_CAPTURE" ;; esac; done
: > "$TOOL_RAN"
CURL
chmod 700 "$BIN/curl"
export PATH="$BIN:$PATH" HUNT_SCOPE_FILE="$TMP/scope.txt"
printf '%s\n' "$HOST" > "$HUNT_SCOPE_FILE"
new_label() {
  label="authreg-$1-$2-$$"; LABELS="$LABELS $label"
  mkdir -p "$ROOT/targets/$label/recon"
  printf 'https://%s/test?x=1\n' "$HOST" > "$ROOT/targets/$label/recon/urls.txt"
  cp "$ROOT/targets/$label/recon/urls.txt" "$ROOT/targets/$label/recon/gf_xss.txt"
  cp "$ROOT/targets/$label/recon/urls.txt" "$ROOT/targets/$label/recon/gf_rce.txt"
  cp "$ROOT/targets/$label/recon/urls.txt" "$ROOT/targets/$label/recon/live.txt"
  if [ "$1" = auth ]; then printf 'Cookie: %s\n' "$COOKIE" | bash "$ROOT/core/session.sh" set-stdin "$label" "$HOST" >/dev/null; fi
}
reset_tool() {
  export TOOL_ARGV="$TMP/$1.argv" TOOL_CAPTURE="$TMP/$1.capture" TOOL_RAN="$TMP/$1.ran" TOOL_PROC="$TMP/$1.proc"
  rm -f "$TOOL_ARGV" "$TOOL_CAPTURE" "$TOOL_RAN" "$TOOL_PROC"
}
has_arg() { tr '\0' '\n' < "$TOOL_ARGV" | grep -Fxq -- "$1"; }
has_cookie() { grep -Fq "$COOKIE" "$TOOL_CAPTURE"; }
secret_not_os_argv() { ! grep -aFq "$COOKIE" "$TOOL_ARGV" && { [ ! -f "$TOOL_PROC" ] || ! grep -aFq "$COOKIE" "$TOOL_PROC"; }; }
secret_not_proc() { [ -f "$TOOL_PROC" ] && ! grep -aFq "$COOKIE" "$TOOL_PROC"; }

new_label auth dalfox; DA="$label"
reset_tool dalfox-auth
bash "$ROOT/modules/dalfox.sh" "$DA" "$ROOT/targets/$DA/recon/gf_xss.txt" >"$TMP/da.out" 2>&1
test -s "$TOOL_RAN"; has_arg --cookie-from-raw; has_cookie; secret_not_os_argv
new_label noauth dalfox; DN="$label"
reset_tool dalfox-noauth
bash "$ROOT/modules/dalfox.sh" "$DN" "$ROOT/targets/$DN/recon/gf_xss.txt" >"$TMP/dn.out" 2>&1
test -s "$TOOL_RAN"; ! has_arg --cookie-from-raw

new_label auth xsstrike; XA="$label"; new_label noauth xsstrike; XN="$label"
export XSSTRIKE_PATH="$TMP/fake-python-tool.py"
reset_tool xs-auth
bash "$ROOT/modules/xsstrike.sh" "$XA" "$ROOT/targets/$XA/recon/gf_xss.txt" >"$TMP/xsa.out" 2>&1
test -s "$TOOL_RAN"; has_arg --headers; has_cookie; secret_not_proc
reset_tool xs-noauth
bash "$ROOT/modules/xsstrike.sh" "$XN" "$ROOT/targets/$XN/recon/gf_xss.txt" >"$TMP/xsn.out" 2>&1
test -s "$TOOL_RAN"; ! has_arg --headers

new_label auth commix; MA="$label"; new_label noauth commix; MN="$label"
export COMMIX_PATH="$TMP/fake-python-tool.py"
reset_tool commix-auth
bash "$ROOT/modules/commix.sh" "$MA" "$ROOT/targets/$MA/recon/gf_rce.txt" >"$TMP/ma.out" 2>&1
test -s "$TOOL_RAN"; tr '\0' '\n' < "$TOOL_ARGV" | grep -Fq -- '--live-cookies='; has_cookie; secret_not_os_argv
reset_tool commix-noauth
bash "$ROOT/modules/commix.sh" "$MN" "$ROOT/targets/$MN/recon/gf_rce.txt" >"$TMP/mn.out" 2>&1
test -s "$TOOL_RAN"; ! tr '\0' '\n' < "$TOOL_ARGV" | grep -Fq -- '--live-cookies'

new_label auth sstimap; SA="$label"; new_label noauth sstimap; SN="$label"
export SSTIMAP_PATH="$TMP/fake-python-tool.py"
reset_tool sstimap-auth
bash "$ROOT/modules/sstimap.sh" "$SA" "$ROOT/targets/$SA/recon/urls.txt" >"$TMP/sa.out" 2>&1
test -s "$TOOL_RAN"; has_arg --cookie; has_cookie; secret_not_proc
reset_tool sstimap-noauth
bash "$ROOT/modules/sstimap.sh" "$SN" "$ROOT/targets/$SN/recon/urls.txt" >"$TMP/sn.out" 2>&1
test -s "$TOOL_RAN"; ! has_arg --cookie

new_label auth curl; CA="$label"; new_label noauth curl; CN="$label"
reset_tool curl-auth
printf 'https://%s/test\nGET\n\n\n\n' "$HOST" | bash "$ROOT/modules/curl-tools.sh" "$CA" >"$TMP/ca.out" 2>&1
test -s "$TOOL_RAN"; tr '\0' '\n' < "$TOOL_ARGV" | grep -Fxq -- '-H'; tr '\0' '\n' < "$TOOL_ARGV" | grep -Fq '@'; has_cookie; secret_not_os_argv
reset_tool curl-noauth
printf 'https://%s/test\nGET\n\n\n\n' "$HOST" | bash "$ROOT/modules/curl-tools.sh" "$CN" >"$TMP/cn.out" 2>&1
test -s "$TOOL_RAN"; ! tr '\0' '\n' < "$TOOL_ARGV" | grep -Fxq -- '-H'

echo "Fake-binary auth wrapper tests completed (execution required on Termux)."
