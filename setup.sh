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
  if checkout_tool "hydra" https://github.com/vanhauser-thc/thc-hydra "$HOME/thc-hydra" configure; then
    # --prefix is the actual fix: plain ./configure defaults to /usr/local,
    # which Termux can't write to. $PREFIX is Termux's writable install path.
    ( cd "$HOME/thc-hydra" && ./configure --prefix="$PREFIX" && make -j2 && make install ) \
      || { warn "hydra build failed -- check $HOME/thc-hydra build output above"; FAILED+=("hydra build"); }
  fi
fi

log "John the Ripper (source build -- not packaged for Termux)"
if command -v john >/dev/null 2>&1 || [ -x ~/john/run/john ]; then
  log "john already installed, skipping build"
else
  if checkout_tool "John the Ripper" https://github.com/openwall/john.git "$HOME/john" src/configure; then
    ( cd "$HOME/john/src" && ./configure && make -s clean && make -sj"$(nproc)" ) \
      || { warn "john build failed -- check $HOME/john/src build output above"; FAILED+=("john build"); }
  fi
fi

# hashcat is intentionally NOT built here: it's GPU-oriented, and without
# root there's no usable OpenCL/GPU backend on Android for it to target --
# a Termux build would only ever run a slow CPU fallback. Run it inside
# the Debian proot below, or on a separate machine, if you need it.

log "XSStrike (modules/xsstrike.sh's external dependency)"
if checkout_tool "XSStrike" https://github.com/s0md3v/XSStrike "$HOME/XSStrike" xsstrike.py; then
  if [ -f "$HOME/XSStrike/requirements.txt" ]; then
    pip install --no-input --break-system-packages -r "$HOME/XSStrike/requirements.txt" \
      || { warn "XSStrike pip deps failed"; FAILED+=("XSStrike deps"); }
  fi
fi

log "commix (modules/commix.sh's external dependency)"
# NOT via pip: the real commixproject/commix has no official pip package --
# the "commix" name on PyPI is an unrelated, unofficial, near-empty wrapper
# from a different author. Git clone is the only legitimate install path.
checkout_tool "Commix" https://github.com/commixproject/commix "$HOME/commix" commix.py || true

log "SSTImap (modules/sstimap.sh's external dependency)"
# NOT the original tplmap (epinna/tplmap): that project is explicitly
# unmaintained and Python-2-only (its own README says so), and its pinned
# requirements.txt (wsgiref==0.1.2, etc.) cannot build on current Python
# at all. SSTImap is the actively maintained, Python-3-compatible
# successor, same author lineage, same basic -u <url> usage.
if checkout_tool "SSTImap" https://github.com/vladko312/SSTImap "$HOME/SSTImap" sstimap.py; then
  if [ -f "$HOME/SSTImap/requirements.txt" ]; then
    pip install --no-input --break-system-packages -r "$HOME/SSTImap/requirements.txt" \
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
elif checkout_tool "WhatWeb" https://github.com/urbanadventurer/WhatWeb "$HOME/WhatWeb" whatweb; then
  if chmod +x "$HOME/WhatWeb/whatweb"; then
    grep -q 'PATH.*WhatWeb' ~/.bashrc 2>/dev/null \
      || echo 'export PATH="$PATH:$HOME/WhatWeb"' >> ~/.bashrc
    export PATH="$PATH:$HOME/WhatWeb"
  else
    warn "WhatWeb entry point is not executable."
    FAILED+=("WhatWeb executable")
  fi
fi

log "nikto (modules/fingerprint.sh)"
if command -v nikto >/dev/null 2>&1 && [ -f "$HOME/nikto/program/nikto.pl" ]; then
  log "nikto already installed, skipping"
elif checkout_tool "Nikto" https://github.com/sullo/nikto "$HOME/nikto" program/nikto.pl; then
  chmod +x "$HOME/nikto/program/nikto.pl" || FAILED+=("Nikto executable")
  # Create the wrapper only when the real Perl entry point exists.
  if [ -f "$HOME/nikto/program/nikto.pl" ]; then
    cat > "$PREFIX/bin/nikto" <<'NIKTOWRAP'
#!/data/data/com.termux/files/usr/bin/bash
exec perl "$HOME/nikto/program/nikto.pl" "$@"
NIKTOWRAP
    chmod +x "$PREFIX/bin/nikto"
  else
    rm -f "$PREFIX/bin/nikto"
    FAILED+=("Nikto wrapper")
  fi
else
  # Never leave a stale wrapper that makes command -v report a broken tool.
  rm -f "$PREFIX/bin/nikto"
fi

log "testssl.sh (modules/tls.sh -- preferred over sslscan when present)"
if command -v testssl.sh >/dev/null 2>&1; then
  log "testssl.sh already installed, skipping"
elif checkout_tool "testssl.sh" https://github.com/drwetter/testssl.sh "$HOME/testssl.sh" testssl.sh; then
  chmod +x "$HOME/testssl.sh/testssl.sh" || FAILED+=("testssl.sh executable")
  grep -q 'PATH.*testssl.sh"' ~/.bashrc 2>/dev/null \
    || echo 'export PATH="$PATH:$HOME/testssl.sh"' >> ~/.bashrc
  export PATH="$PATH:$HOME/testssl.sh"
fi

log "wafw00f (modules/wafw00f.sh) -- official PyPI package, confirmed"
if command -v wafw00f >/dev/null 2>&1; then
  log "wafw00f already installed, skipping"
else
  pip install --no-input --break-system-packages wafw00f \
    || { warn "wafw00f pip install failed"; FAILED+=("wafw00f"); }
fi

log "Corsy (modules/corsy.sh)"
if checkout_tool "Corsy" https://github.com/s0md3v/Corsy "$HOME/Corsy" corsy.py; then
  pip install --no-input --break-system-packages requests \
    || { warn "Corsy's one dependency (requests) failed to install"; FAILED+=("Corsy deps"); }
fi

log "Wordlists"
mkdir -p ~/wordlists
if [ "${WORDLISTS:-0}" = "1" ]; then
  if [ -d "$HOME/wordlists/SecLists" ]; then
    log "SecLists already present, skipping"
  else
    log "SecLists (large)"
    git clone --depth 1 https://github.com/danielmiessler/SecLists "$HOME/wordlists/SecLists" || FAILED+=("SecLists")
  fi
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
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get upgrade -y
apt-get install -y ca-certificates curl wget git jq unzip nmap \
  python3 python3-pip python3-venv build-essential default-jre-headless \
  firefox-esr procps net-tools dnsutils gnupg
mkdir -p /opt/caido /root/hunt
DEBIAN_FAILED=0

# Caido CLI (arm64). Failures are reported to the outer setup summary.
RELEASE="$(curl -fsSL https://caido.download/releases/latest)" || {
  echo "Caido release metadata download failed."
  DEBIAN_FAILED=1
  RELEASE=""
}
if [ -n "$RELEASE" ]; then
  URL="$(printf "%s" "$RELEASE" | jq -r ".links[] | select(.kind==\"cli\" and .os==\"linux\" and .arch==\"aarch64\") | .link")"
  if [ -n "$URL" ] && [ "$URL" != "null" ] \
    && curl -fL "$URL" -o /tmp/caido.tar.gz \
    && tar -xzf /tmp/caido.tar.gz -C /opt/caido \
    && [ -f /opt/caido/caido-cli ]; then
    chmod +x /opt/caido/caido-cli
    ln -sf /opt/caido/caido-cli /usr/local/bin/caido-cli
    echo "--- Caido CLI binary check ---"
    file /opt/caido/caido-cli 2>&1 || echo "file(1) not available to check binary type"
    ls -la /opt/caido/
  else
    echo "Caido CLI download or extraction failed."
    DEBIAN_FAILED=1
  fi
fi

# Metasploit Framework -- official Rapid7 installer.
if command -v msfconsole >/dev/null 2>&1; then
  echo "metasploit already installed, skipping"
else
  if curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb -o /tmp/msfinstall \
    && chmod +x /tmp/msfinstall \
    && /tmp/msfinstall \
    && command -v msfconsole >/dev/null 2>&1; then
    echo "Metasploit installed successfully."
  else
    echo "Metasploit install failed or msfconsole is missing."
    DEBIAN_FAILED=1
  fi
fi

exit "$DEBIAN_FAILED"
' || FAILED+=("debian provisioning")

echo "Checking core dependencies..."
missing=()
for c in bash age openssl tmux git curl jq python3; do
  command -v "$c" >/dev/null 2>&1 || missing+=("$c")
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "Still missing: ${missing[*]} -- install attempted above but didn't take."
  echo "Try manually: pkg install -y ${missing[*]}"
  FAILED+=("core dependencies")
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
echo
echo "V2 workspace initialized at: $ROOT"
echo "Next: edit config/scope.txt with your program's real written scope"
echo "      before running any module against a real target."
echo
echo "Run: source ~/.bashrc"
echo "Enter Debian: deb"
echo "Start Caido (inside deb): caido-cli --listen 127.0.0.1:8080"
echo "hydra/john are native Termux now -- just run: hydra -h / john"
if [ "${#FAILED[@]}" -gt 0 ]; then
  printf '\nFailed or incomplete components: %s\n' "${FAILED[@]}"
  echo "Setup finished partially. Resolve the listed failures before relying on every menu feature."
  exit 1
fi
echo "All requested setup steps completed successfully."
