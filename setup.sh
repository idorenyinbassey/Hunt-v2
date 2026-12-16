#!/data/data/com.termux/files/usr/bin/bash
# setup.sh — V2 workspace init AND full dependency installation (Termux +
# proot Debian). Earlier versions of this file only checked for deps and
# told you the apt/pkg command to run yourself; this version actually
# installs everything a fresh Termux needs, folded in from a separately
# maintained prep script once its bugs got ironed out. Safe to re-run:
# every install step below is guarded so it skips or no-ops on anything
# already present instead of reinstalling or duplicating work.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
export DEBIAN_FRONTEND=noninteractive

log(){ printf '\n\033[1;32m[+] %s\033[0m\n' "$*"; }
warn(){ printf '\n\033[1;33m[!] %s\033[0m\n' "$*"; }
FAILED=()

# ---- V2 workspace layout (unchanged) ----
mkdir -p "$ROOT"/{config,core,modules,targets,runs,logs,reports,tests}
mkdir -p "$ROOT"/private/sessions/metadata "$ROOT"/private/sessions/data
chmod 700 "$ROOT"/private "$ROOT"/private/sessions "$ROOT"/private/sessions/metadata "$ROOT"/private/sessions/data

[ -f "$ROOT/config/scope.txt" ] || cp "$ROOT/config/scope.txt.example" "$ROOT/config/scope.txt"

termux-wake-lock 2>/dev/null || true
trap 'termux-wake-unlock 2>/dev/null || true' EXIT

# Clone a missing external tool, or update an existing checkout. A failed
# pull does not invalidate an already-present tool; a failed first clone
# or missing expected entry point is recorded as an installation failure.
checkout_tool() {
  local label="$1" url="$2" dir="$3" entry="$4"
  if [ -d "$dir/.git" ]; then
    if ! git -C "$dir" pull --ff-only; then
      warn "$label update failed; keeping the existing checkout."
    fi
  elif [ -e "$dir" ]; then
    warn "$dir exists but is not a Git checkout; checking its entry point."
  else
    if ! git clone "$url" "$dir"; then
      warn "$label clone failed."
      FAILED+=("$label clone")
      return 1
    fi
  fi
  if [ -n "$entry" ] && [ ! -f "$dir/$entry" ]; then
    warn "$label entry point missing: $dir/$entry"
    FAILED+=("$label entry point")
    return 1
  fi
  return 0
}

log "Updating Termux"
pkg update -y || { warn "Termux package index update failed."; FAILED+=("pkg update"); }
pkg upgrade -y -o Dpkg::Options::="--force-confnew" || { warn "Termux package upgrade failed."; FAILED+=("pkg upgrade"); }

log "Base packages"
# hydra/john/hashcat are NOT in this list -- Termux dropped them from its
# repos years ago, and mixing an unknown package name into one `pkg
# install` call makes apt abort the WHOLE transaction, installing NONE of
# the listed packages, not just skip the bad one. hydra/john are built
# from source further down instead; hashcat is skipped (see note there).
# openssl-tool (not plain "openssl") is what actually provides the
# `openssl` CLI binary this script's own dependency check looks for below.
pkg install -y git curl wget golang python nodejs rust clang make \
  tmux neovim nmap jq openssh termux-api proot-distro unzip zip \
  dnsutils whois openssl-tool libffi libxml2 libxslt which net-tools \
  android-tools autoconf automake libtool pkg-config libssh perl \
  age fzf ruby sslscan \
  || FAILED+=("base packages")
# ruby: needed by whatweb (modules/fingerprint.sh). sslscan: Termux
# genuinely packages this one -- confirmed against its own build.sh --
# unlike testssl.sh/nikto/whatweb below, which aren't packaged anywhere.

log "Go env"
grep -q 'GOPATH' ~/.bashrc 2>/dev/null || cat >> ~/.bashrc << 'RC'
export GOPATH=$HOME/go
export PATH=$PATH:$GOPATH/bin
export PATH=$PATH:$HOME/john/run
alias deb='proot-distro login debian --shared-tmp'
RC
export GOPATH=$HOME/go; export PATH=$PATH:$GOPATH/bin

goi(){ log "go install $1"; go install -v "$1" || FAILED+=("$1"); }
goi github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
goi github.com/projectdiscovery/httpx/cmd/httpx@latest
goi github.com/projectdiscovery/dnsx/cmd/dnsx@latest
goi github.com/projectdiscovery/katana/cmd/katana@latest
goi github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
goi github.com/ffuf/ffuf/v2@latest
goi github.com/lc/gau/v2/cmd/gau@latest
goi github.com/tomnomnom/waybackurls@latest
goi github.com/tomnomnom/assetfinder@latest
goi github.com/tomnomnom/anew@latest
goi github.com/tomnomnom/gf@latest
goi github.com/tomnomnom/unfurl@latest
goi github.com/hahwul/dalfox/v2@latest
goi github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
# amass moved its own import path from the old OWASP/Amass to
# owasp-amass/amass/v4 -- this is the current one per the project's own
# README, not the stale path still floating around in older guides.
goi github.com/owasp-amass/amass/v4/...@master

log "Python tools"
# --break-system-packages: current Termux python marks itself
# externally-managed (PEP 668); plain pip install fails outright without it.
pip install --no-input --break-system-packages arjun sqlmap hashid || FAILED+=("pip tools")
# Optional, slow to build (needs rust): pip install --break-system-packages mitmproxy

log "gf patterns"
[ -d ~/.gf ] || git clone https://github.com/1ndianl33t/Gf-Patterns ~/.gf || FAILED+=("gf patterns")

log "Nuclei templates"
nuclei -update-templates 2>/dev/null || true

log "Hydra (source build -- not packaged for Termux)"
if command -v hydra >/dev/null 2>&1; then
  log "hydra already installed, skipping build"
else
  pkg install -y zlib libcrypt libiconv || FAILED+=("hydra deps")
  if [ -d ~/thc-hydra/.git ]; then
    (cd ~/thc-hydra && git pull) || true
  else
    git clone https://github.com/vanhauser-thc/thc-hydra ~/thc-hydra || true
  fi
  # --prefix is the actual fix: plain ./configure defaults to /usr/local,
  # which Termux can't write to. $PREFIX is Termux's own env var for its
  # real writable install location -- nothing to source or hardcode here.
  ( cd ~/thc-hydra && ./configure --prefix="$PREFIX" && make -j2 && make install ) \
    || { warn "hydra build failed -- check ~/thc-hydra build output above"; FAILED+=("hydra build"); }
fi

log "John the Ripper (source build -- not packaged for Termux)"
if command -v john >/dev/null 2>&1 || [ -x ~/john/run/john ]; then
  log "john already installed, skipping build"
else
  if [ -d ~/john/.git ]; then
    (cd ~/john && git pull) || true
  else
    git clone https://github.com/openwall/john.git ~/john || true
  fi
  ( cd ~/john/src && ./configure && make -s clean && make -sj"$(nproc)" ) \
    || { warn "john build failed -- check ~/john/src build output above"; FAILED+=("john build"); }
fi

# hashcat is intentionally NOT built here: it's GPU-oriented, and without
# root there's no usable OpenCL/GPU backend on Android for it to target --
# a Termux build would only ever run a slow CPU fallback. Run it inside
# the Debian proot below, or on a separate machine, if you need it.

log "XSStrike (modules/xsstrike.sh's external dependency)"
if [ -f ~/XSStrike/xsstrike.py ]; then
  log "XSStrike already present, skipping"
else
  git clone https://github.com/s0md3v/XSStrike ~/XSStrike || true
  if [ -f ~/XSStrike/requirements.txt ]; then
    pip install --no-input --break-system-packages -r ~/XSStrike/requirements.txt \
      || { warn "XSStrike pip deps failed"; FAILED+=("XSStrike deps"); }
  fi
fi

log "commix (modules/commix.sh's external dependency)"
# NOT via pip: the real commixproject/commix has no official pip package --
# the "commix" name on PyPI is an unrelated, unofficial, near-empty wrapper
# from a different author. Git clone is the only legitimate install path.
if [ -f ~/commix/commix.py ]; then
  log "commix already present, skipping"
else
  git clone https://github.com/commixproject/commix ~/commix || true
fi

log "SSTImap (modules/sstimap.sh's external dependency)"
# NOT the original tplmap (epinna/tplmap): that project is explicitly
# unmaintained and Python-2-only (its own README says so), and its pinned
# requirements.txt (wsgiref==0.1.2, etc.) cannot build on current Python
# at all. SSTImap is the actively maintained, Python-3-compatible
# successor, same author lineage, same basic -u <url> usage.
if [ -f ~/SSTImap/sstimap.py ]; then
  log "SSTImap already present, skipping"
else
  git clone https://github.com/vladko312/SSTImap ~/SSTImap || true
  if [ -f ~/SSTImap/requirements.txt ]; then
    pip install --no-input --break-system-packages -r ~/SSTImap/requirements.txt \
      || { warn "SSTImap pip deps failed"; FAILED+=("SSTImap deps"); }
  fi
fi

log "Fallback / gap-fill tools (menu options 13-21's remaining gaps)"
# These are the fallback-menu tools that weren't already covered above
# (dalfox/commix/SSTImap) or just added (naabu/amass). whatweb and nikto
# are not packaged anywhere for Termux -- confirmed, same situation as
# hydra/john/nikto originally -- so they're git-cloned and PATH-wired
# instead, same pattern as everything else in this toolkit that has no
# real package. wafw00f's PyPI package IS the genuine official one from
# EnableSecurity (unlike commix's PyPI situation) -- confirmed against
# its own README before relying on it here.

log "whatweb (modules/fingerprint.sh)"
if command -v whatweb >/dev/null 2>&1; then
  log "whatweb already installed, skipping"
else
  if [ -d ~/WhatWeb/.git ]; then
    (cd ~/WhatWeb && git pull) || true
  else
    git clone https://github.com/urbanadventurer/WhatWeb ~/WhatWeb || true
  fi
  grep -q 'PATH.*WhatWeb' ~/.bashrc 2>/dev/null \
    || echo 'export PATH="$PATH:$HOME/WhatWeb"' >> ~/.bashrc
  export PATH="$PATH:$HOME/WhatWeb"
  chmod +x ~/WhatWeb/whatweb 2>/dev/null || true
fi

log "nikto (modules/fingerprint.sh)"
if command -v nikto >/dev/null 2>&1; then
  log "nikto already installed, skipping"
else
  if [ -d ~/nikto/.git ]; then
    (cd ~/nikto && git pull) || true
  else
    git clone https://github.com/sullo/nikto ~/nikto || true
  fi
  chmod +x ~/nikto/program/nikto.pl 2>/dev/null || true
  # The actual script is nikto.pl, not nikto -- modules/fingerprint.sh
  # checks `command -v nikto` specifically, so a bare PATH addition
  # wouldn't satisfy it. A real wrapper, not a shell alias (aliases
  # don't exist for non-interactive script invocation), is what's needed.
  cat > "$PREFIX/bin/nikto" <<'NIKTOWRAP'
#!/data/data/com.termux/files/usr/bin/bash
exec perl "$HOME/nikto/program/nikto.pl" "$@"
NIKTOWRAP
  chmod +x "$PREFIX/bin/nikto"
fi

log "testssl.sh (modules/tls.sh -- preferred over sslscan when present)"
if command -v testssl.sh >/dev/null 2>&1; then
  log "testssl.sh already installed, skipping"
else
  if [ -d ~/testssl.sh/.git ]; then
    (cd ~/testssl.sh && git pull) || true
  else
    git clone --depth 1 https://github.com/drwetter/testssl.sh ~/testssl.sh || true
  fi
  chmod +x ~/testssl.sh/testssl.sh 2>/dev/null || true
  grep -q 'PATH.*testssl.sh"' ~/.bashrc 2>/dev/null \
    || echo 'export PATH="$PATH:$HOME/testssl.sh"' >> ~/.bashrc
  export PATH="$PATH:$HOME/testssl.sh"
fi

log "wafw00f (modules/wafw00f.sh) -- official PyPI package, confirmed"
pip install --no-input --break-system-packages wafw00f \
  || { warn "wafw00f pip install failed"; FAILED+=("wafw00f"); }

log "Corsy (modules/corsy.sh)"
if [ -f ~/Corsy/corsy.py ]; then
  log "Corsy already present, skipping"
else
  git clone https://github.com/s0md3v/Corsy ~/Corsy || true
  pip install --no-input --break-system-packages requests \
    || { warn "Corsy's one dependency (requests) failed to install"; FAILED+=("Corsy deps"); }
fi

log "Wordlists"
mkdir -p ~/wordlists
if [ "${WORDLISTS:-0}" = "1" ]; then
  log "SecLists (large)"
  git clone --depth 1 https://github.com/danielmiessler/SecLists ~/wordlists/SecLists || FAILED+=("SecLists")
fi

log "Debian proot"
# Testing the actual condition (can we log in?) instead of grepping
# `proot-distro list` output -- that text format differs between the
# proot-distro version Termux's pkg ships and newer rewrites, so parsing
# it is fragile. Also avoids the harmless but noisy "container 'debian'
# already exists" error on reruns.
if proot-distro login debian -- true 2>/dev/null; then
  log "Debian proot already installed, skipping"
else
  proot-distro install debian || FAILED+=("proot-distro install")
fi

log "Provisioning Debian"
proot-distro login debian -- bash -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -y && apt-get upgrade -y
apt-get install -y ca-certificates curl wget git jq unzip nmap \
  python3 python3-pip python3-venv build-essential default-jre-headless \
  firefox-esr procps net-tools dnsutils gnupg
mkdir -p /opt/caido /root/hunt
# Caido CLI (arm64). Get the latest release info from caido.download, not GitHub releases.
VER=$(curl -sL https://caido.download/releases/latest | jq -r ".version")
URL=$(curl -sL https://caido.download/releases/latest \
  | jq -r ".links[] | select(.kind==\"cli\" and .os==\"linux\" and .arch==\"aarch64\") | .link")
if [ -n "$URL" ] && [ "$URL" != "null" ]; then
  curl -L "$URL" -o /tmp/caido.tar.gz && tar -xzf /tmp/caido.tar.gz -C /opt/caido
  chmod +x /opt/caido/caido-cli 2>/dev/null
  ln -sf /opt/caido/caido-cli /usr/local/bin/caido-cli
  # Diagnostic only -- NOT a fix for "Caido not launching". If it still
  # will not run, the actual runtime error (missing shared lib, proot
  # syscall rejection, etc.) is what is needed to debug it properly;
  # this just surfaces what got installed so that error is easier to read.
  echo "--- Caido CLI binary check ---"
  file /opt/caido/caido-cli 2>&1 || echo "file(1) not available to check binary type"
  ls -la /opt/caido/
else
  echo "Caido URL not found automatically."
  echo "Check manually: curl -sL https://caido.download/releases/latest | head -c 600"
  echo "Or download the linux-aarch64 CLI from caido.io/download into /opt/caido"
fi

# Metasploit Framework -- official rapid7 nightly-installer one-liner.
# This is a large install (framework + Ruby gems), expect it to take a
# while on mobile data; run this on Wi-Fi.
if command -v msfconsole >/dev/null 2>&1; then
  echo "metasploit already installed, skipping"
else
  curl -sL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb -o /tmp/msfinstall \
    && chmod +x /tmp/msfinstall \
    && /tmp/msfinstall \
    || echo "metasploit install failed -- see output above"
fi
' || FAILED+=("debian provisioning")

echo "Checking core dependencies..."
missing=()
for c in bash age openssl tmux git curl jq python3; do
  command -v "$c" >/dev/null 2>&1 || missing+=("$c")
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "Still missing: ${missing[*]} -- install attempted above but didn't take."
  echo "Try manually: pkg install -y ${missing[*]}"
else
  echo "All core dependencies present."
fi

echo "Checking optional dependencies..."
if command -v fzf >/dev/null 2>&1; then
  echo "fzf found -- recon.sh's interactive nuclei template-category picker is available."
else
  echo "fzf not found -- recon.sh will just use the default -severity filter for nuclei."
fi

log "Done"
[ ${#FAILED[@]} -gt 0 ] && printf 'Failed: %s\n' "${FAILED[@]}"
echo
echo "V2 workspace ready at: $ROOT"
echo "Next: edit config/scope.txt with your program's real written scope"
echo "      before running any module against a real target."
echo
echo "Run: source ~/.bashrc"
echo "Enter Debian: deb"
echo "Start Caido (inside deb): caido-cli --listen 127.0.0.1:8080"
echo "hydra/john are native Termux now -- just run: hydra -h / john"
