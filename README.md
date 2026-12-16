# Hunt Toolkit V2

A safety-hardened rebuild of a 10-script mobile pentest/bug-bounty toolkit.
Active tooling (recon, scanning, sqlmap, hydra, john, etc.) runs natively
in Termux, no root required; a Debian proot runs alongside it specifically
for Caido and anything else that needs a fuller glibc environment. The
original tools and their actual options are preserved; what's new is a
scope allowlist, an emergency STOP switch, encrypted session storage,
per-run tracking, evidence scaffolding, and a set of gap-fill tools that
get recommended (never auto-run) when a primary tool comes up short.

> **Authorized use only.** Every module here is an active scanning/attack
> tool. Use it only against systems you own or are explicitly authorized to
> test under a program's written scope — the scope allowlist (`config/
> scope.txt`, gitignored, never committed) and STOP switch exist to make
> that boundary hard to cross by accident, not to make unauthorized use
> safe. You are responsible for how you use this. The author provides no
> warranty and accepts no liability for misuse — see `LICENSE`.

## Project policies

- [Disclaimer](DISCLAIMER.md) — authorized-use requirements, responsibilities, warranty, and liability.
- [Contributing](CONTRIBUTING.md) — guidelines for issues, pull requests, code quality, testing, and responsible security reporting.
- [Security policy](SECURITY.md) — how to report vulnerabilities privately.

## Layout

```
hunt.sh, setup.sh, update.sh         -- entry points
config/
  scope.txt                         -- the allowlist everything checks against (gitignored --
                                        setup.sh creates it from scope.txt.example on first run)
  scope.txt.example                 -- committed template; never put real scope in the real one
  settings.conf                     -- rate ceilings, SQLI/brute-force on-off switches
  update-targets.txt                -- git-cloned tools for update.sh to pull
core/
  common.sh       -- shared helpers, label validation
  scope.sh        -- allowlist checker (host/wildcard matching)
  safety.sh       -- STOP switch, active-operation confirmation gate
  logging.sh      -- per-run logging with secret redaction
  session.sh      -- age-encrypted session/cookie storage
  runner.sh       -- per-run directories, stage success/failure tracking
  report.sh       -- report.md / findings.csv / evidence-index.csv scaffolding
  recommend.sh    -- "try this instead/also" messaging (never auto-chains)
  nuclei_picker.sh -- optional fzf picker for nuclei's template categories (see below)
modules/
  recon.sh        -- subfinder, assetfinder, dnsx, httpx, gau, katana, gf, nuclei
  scan.sh         -- nmap, ffuf, arjun
  auth.sh         -- login flow -> encrypted session store
  sqlmap.sh       -- SQL injection (disabled by default)
  brute.sh        -- Hydra credential testing (disabled by default)
  crack.sh        -- John/Hashcat offline hash cracking
  xsstrike.sh     -- XSStrike XSS testing
  wpscan.sh       -- WordPress vulnerability scanning
  curl-tools.sh   -- ad-hoc scope-gated HTTP requests, logged as evidence
  amass.sh        -- subdomain enum fallback for recon.sh
  naabu.sh        -- port-scan fallback for scan.sh
  fingerprint.sh  -- whatweb/nikto, deeper fingerprinting follow-up
  tls.sh          -- testssl.sh/sslscan, TLS config check
  dalfox.sh       -- XSS second opinion / fallback for xsstrike.sh
  wafw00f.sh      -- WAF identification
  corsy.sh        -- CORS misconfiguration check
  commix.sh       -- OS command injection (disabled-by-default-equivalent: gated, not a sqlmap substitute)
  sstimap.sh      -- SSTI (template injection) detection, via SSTImap (NOT the abandoned, Python-2-only tplmap); detection only, no --os-shell/-i automation
targets/<label>/      -- per-target working files (recon output, loot, etc.)
runs/<label>/<run-id>/<stage>/   -- per-run isolated output + success/failure status
private/sessions/     -- age-encrypted cookies/tokens (never plaintext)
reports/<label>/      -- report.md, findings.csv, evidence-index.csv
logs/                 -- update.sh run logs
tests/                -- automated test suite (see below)
```

## Quick start (do this before testing anything real)

1. **Back up your original scripts**, if you haven't already:
   ```bash
   mkdir -p ~/backups
   cp -a ~/pentest-toolkit ~/backups/pentest-toolkit-original
   ```
2. **Unzip and set up:**
   ```bash
   cd ~ && unzip hunt-v2.zip && cd hunt-v2
   bash setup.sh
   ```
   `setup.sh` sets up the V2 workspace layout and permissions, **and**
   installs the actual tooling: base Termux packages, the Go-based recon
   tools (subfinder/httpx/nuclei/katana/dnsx/assetfinder/gau/gf/anew/
   ffuf/dalfox/waybackurls/unfurl), arjun/sqlmap/hashid via pip, gf
   patterns, nuclei templates, hydra and john built from source (not
   packaged for Termux), XSStrike/commix/SSTImap/whatweb/nikto/testssl.sh
   git-cloned for their respective modules (none of these has a real
   pip/pkg install — see the note on commix below if you're wondering
   why; SSTImap is used instead of the original tplmap, which is
   explicitly unmaintained and Python-2-only — its pinned dependencies
   don't even build on current Python at all, not just a pip quirk),
   `naabu`/`amass` via `go install` alongside the recon tools, `sslscan`
   and `wafw00f` via genuine Termux/PyPI packages (confirmed, unlike
   commix's PyPI situation), `Corsy` git-cloned, a Debian
   proot with Caido's CLI and Metasploit Framework (via rapid7's own
   nightly-installer script — this one's a large download, do it on
   Wi-Fi), and a `~/wordlists` directory (set `WORDLISTS=1 bash setup.sh`
   to also pull the full SecLists clone, which is large). It's safe to
   re-run: every step is guarded to skip or no-op on anything already
   installed rather than reinstalling or duplicating work. hashcat is
   intentionally not built — no root means no real GPU backend on
   Android, so run it inside the Debian proot or on another machine
   instead.

   A real bug worth knowing about if you ever touch `modules/commix.sh`:
   the actual commixproject/commix tool has no official pip package or
   binary install at all — it's git-clone-and-run-as-a-script, same as
   XSStrike. A package literally named `commix` *does* exist on PyPI,
   but it's an unrelated, unofficial, near-empty wrapper from a
   different author — `pip install commix` does not get you the real
   tool. `setup.sh` only ever git-clones it for exactly this reason.
3. **Set your real scope:**
   ```bash
   nano config/scope.txt
   ```
   Replace the placeholder lines with the program's actual written scope.
   Every active module refuses to touch a host that isn't listed here —
   including a wildcard entry (`*.example.com`) that does **not** also
   authorize the bare base domain unless that's listed separately too.
4. **Verify the session manager once, by hand** (the one thing this
   couldn't be pre-verified for you — it needs a real interactive terminal):
   ```bash
   bash core/session.sh set test
   bash core/session.sh get test     # wrong passphrase -> should fail
   bash core/session.sh get test     # right passphrase -> should print it
   bash core/session.sh delete test
   ```
5. **Run the test suite:**
   ```bash
   for t in tests/test-*.sh; do echo "== $t =="; bash "$t"; done
   ```

## Keeping Termux alive during long jobs

Android kills backgrounded apps to save battery, and Termux is not
exempt by default — a recon run or sqlmap session can die mid-way just
from switching apps or the screen timing out. Before anything long:

- `termux-wake-lock` at the start of a session (`huntoff` to release it
  when you're done, if you've aliased it) keeps the CPU from sleeping.
- Android Settings → Apps → Termux → Battery → **Unrestricted** (not
  "Optimized") — this is the single biggest cause of Termux getting
  killed outright, independent of the wake lock.
- Some OEMs (Samsung, Xiaomi/MIUI, OnePlus, etc.) run their own
  background killer on top of stock Android — check dontkillmyapp.com
  for your specific device if jobs still die with both of the above set.
- Run inside **tmux** regardless of the above (see below) — it's the
  backstop if a kill still slips through.

## Using it

`bash hunt.sh` opens a menu — it's a convenience layer only; every module
re-checks scope/STOP itself regardless of how it's launched, so calling a
module directly (`bash modules/recon.sh example.com acme`) is just as safe.

```
1.  Target workspace          -- opens/attaches a per-target tmux session
2.  Session manager           -- set/list/show/get/delete encrypted sessions
3.  Reconnaissance            -- recon.sh
4.  Authorized scanning       -- scan.sh
5.  SQL injection testing     -- sqlmap.sh (off by default)
6.  Offline hash analysis     -- crack.sh
7.  Evidence and reports      -- scaffolds reports/<label>/
8.  View run history          -- lists runs/<label>/<run-id>/
9.  STOP / emergency halt     -- toggles the STOP file
10. XSS testing (XSStrike)
11. WordPress scanning (WPScan)
12. Ad-hoc HTTP requests (curl)
--- fallback / gap-fill tools ---
13. Subdomain enum fallback (amass)
14. Port-scan fallback (naabu)
15. Deeper fingerprinting (whatweb/nikto)
16. TLS/SSL check (testssl.sh/sslscan)
17. XSS second opinion (dalfox)
18. WAF fingerprinting (wafw00f)
19. CORS misconfig check (Corsy)
20. Command injection testing (commix)
0.  Exit
```

Typical flow: workspace (1) → recon (3) → scan (4) → whichever vuln-class tools apply → evidence (7).

**Authenticated scanner mode is temporarily disabled** in wrappers that pass
cookies as command-line arguments. This includes recon, scan, sqlmap, WPScan,
Commix, Dalfox, SSTImap, and ad-hoc curl. The reason is that command-line
arguments may be visible to other local processes. The encrypted session
manager and login flow remain available, but do not pass session cookies to
scanner tools until a protected request-file or equivalent interface is added.

Brute-force and SQLi stay off until you deliberately flip them in
`config/settings.conf` (`BRUTE_FORCE_ENABLED=1`, `SQLI_ENABLED=1`), and
only after separately confirming the program's rules actually allow that
kind of testing.

### tmux sessions (menu option 1)

"Target workspace" doesn't just `cd` you somewhere — it opens a tmux
session scoped to that target, named `hunt-<label>` (e.g. `hunt-acme`).
Picking it again for the same label re-attaches to the same session
instead of starting a fresh one; picking it for a different label gets
its own separate session, so two targets never collide the way they
could in the original toolkit (which used one fixed session name for
everything).

Why this matters specifically on a phone: Android can and will kill
Termux's process in the background (app switch, screen off, a battery
manager deciding it's idle) unless you've exempted it — see "Keeping
Termux alive during long jobs" above. A plain shell dies with Termux; a
tmux session survives it, because tmux's server process keeps running
independently and whatever was mid-run inside it (recon, a scan, sqlmap
grinding through a long run) just keeps going. Re-opening Termux and
re-attaching is normal, not a recovery step.

Useful commands if you want to work with the sessions directly, outside
`hunt.sh`'s menu:

```bash
tmux ls                      # list every running hunt-<label> session
tmux attach -t hunt-acme     # jump back into a specific one
# inside a session: Ctrl+b then d -- detaches without killing it
tmux kill-session -t hunt-acme   # actually end one when you're done with it
```

If `tmux` isn't installed, option 1 just warns you and tells you which
directory to `cd` into manually (`targets/<label>`) — everything still
works, you just lose the keep-alive-through-backgrounding benefit above.

## Debian proot (Caido and other GUI/heavier tooling)

`setup.sh` provisions a Debian container via `proot-distro` alongside
the native Termux tooling — not a replacement for it. Everything in
"Using it" above (recon, scan, sqlmap, etc.) runs natively in Termux;
the Debian proot exists specifically for Caido (a proxy/intercept tool
for manual testing, the kind of thing you'd normally run as a desktop
GUI app) and anything else that wants a fuller glibc Linux environment
than Termux's bionic-libc userspace provides.

What's in there after `setup.sh` runs: `nmap`, `python3`, `git`,
`build-essential`, `firefox-esr`, Caido's CLI at `/usr/local/bin/
caido-cli` (fetched from `caido.download`'s own release API — if that
step failed silently during setup, see the fallback instructions it
printed, or check manually with `curl -sL https://caido.download/
releases/latest`), and Metasploit Framework (via rapid7's own official
nightly-installer script, not a distro package — this is a large
install, do it on Wi-Fi).

Entering it and starting things:

```bash
deb                                         # alias for: proot-distro login debian --shared-tmp
caido-cli --listen 127.0.0.1:8080
msfconsole
```

Then, in Firefox (inside the proot, since that's where `firefox-esr`
was installed) or any browser on the device: install the **FoxyProxy**
extension and point it at `127.0.0.1:8080`. Don't rely on Android's
system-wide Wi-Fi proxy setting for this — it's not reliably honored by
every Firefox build, which is exactly why FoxyProxy is the documented
path here rather than the OS-level proxy toggle.

Caido confirmed working inside the proot on a real device. An earlier
"won't launch" report turned out to be running `caido` instead of the
actual binary name, `caido-cli` — worth remembering if you ever see the
same symptom again before assuming something's actually broken.

Metasploit's *installer* failed on a real device with `the 'gpg' command
is required but was not found` — the minimal Debian proot image doesn't
include `gnupg`, which rapid7's installer needs to add their signing
key. `setup.sh` now installs `gnupg` alongside the other base packages
before running it. Whether `msfconsole` actually launches cleanly after
that hasn't been separately confirmed yet — if you hit a different
issue there, capture the exact error output rather than assuming it's
the same fix. `setup.sh` prints the installed Caido binary's `file(1)`
output as a diagnostic during provisioning, which was never actually
needed for Caido's own issue but stays in case a real binary-
compatibility problem shows up with something else later.

Why hydra/john aren't in here: they build and run fine natively in
Termux once configured with the right install prefix (`./configure
--prefix="$PREFIX"` — see `setup.sh`'s own build steps for the working
version), so there's no reason to duplicate them inside the proot too.
Debian is specifically for the handful of tools that genuinely need a
non-Termux environment, not a second copy of everything.

## Fallback / gap-fill tools

Each targets a specific primary tool. The primary tool recommends the
fallback automatically when relevant — it only ever prints a suggestion or
asks "run it now? (y/n)"; it never silently chains into another active
tool (`core/recommend.sh`).

| Gap it fills | Module | Recommended by | When |
|---|---|---|---|
| Subdomain enum came up thin | `amass.sh` | `recon.sh` | ≤2 subdomains found |
| Lots of 403/406 responses | `wafw00f.sh` | `recon.sh` | over half of probed hosts blocked |
| nmap missing/broken | `naabu.sh` | `scan.sh` | nmap not on PATH |
| Found HTTPS hosts | `tls.sh` | `scan.sh` | after any scan with an https:// live host |
| ffuf found directory hits | `fingerprint.sh` | `scan.sh` | ffuf output files exist |
| XSStrike errored or found nothing | `dalfox.sh` | `xsstrike.sh` | non-zero exit or no "vulnerable" in output |
| sqlmap only covers SQLi | `commix.sh` | `sqlmap.sh` | recon's `gf_rce.txt` has entries (different bug class, not a sqlmap substitute) |
| CORS misconfig | `corsy.sh` | — run manually, good follow-up on `live.txt` | |

None of these are vendored — same as nmap/sqlmap/hydra, you install them
yourself: `amass`, `naabu`, `whatweb`/`nikto`, `testssl.sh`/`sslscan`,
`dalfox`, `wafw00f` are packages; XSStrike/Corsy/commix are git-clones.

## Nuclei template picker (optional, fzf)

By default `recon.sh`'s nuclei step runs with a fixed `-severity
medium,high,critical` filter, same as always. If `fzf` is installed
(`pkg install fzf`) and you're at a real interactive terminal, it now
offers an fzf picker instead: multi-select category subdirectories
(`cves`, `exposures`, `misconfiguration`, `default-logins`, etc.) from
your `nuclei-templates` clone and it runs `-t <dir>` for each one you
pick, rather than the severity filter.

This is additive, never required:
- No fzf installed -> falls straight back to `-severity`, no prompt
- Not an interactive terminal (e.g. launched from `update.sh` or a cron
  job) -> same fallback
- You press ESC, or select nothing and hit enter -> same fallback
- `NUCLEI_TEMPLATES_DIR` (default `$HOME/nuclei-templates`, set in
  `config/settings.conf`) doesn't exist or has no category subdirs ->
  same fallback

Nothing about scope/STOP changes for this — the picker only reads local
template directory names off disk, it doesn't touch the network, and the
existing `hunt_stop_check` immediately before the nuclei step still runs
first either way.

## Wordlists

Not bundled (SecLists alone is hundreds of MB). Expected paths, same as
your original scripts used:
```
~/wordlists/SecLists/Discovery/Web-Content/raft-medium-directories.txt   (scan.sh / ffuf)
~/wordlists/SecLists/Passwords/Common-Credentials/10k-most-common.txt    (brute.sh / hydra)
~/wordlists/SecLists/Passwords/Leaked-Databases/rockyou.txt              (crack.sh)
```
Every module also prompts for a path at runtime, so a different location
works fine too.

## Keeping tools current

```bash
bash update.sh
```
One pass across everything: pkg/apt upgrade, your original `~/update.sh`
if you still keep one (`HUNT_ORIGINAL_UPDATE` to point elsewhere), a
reinstall of the Go-based recon tools, nuclei's templates, any git-cloned
tools listed in `config/update-targets.txt` (uncomment/add what you
actually cloned), and the wpscan gem. Each step is independent — one
missing or failing tool doesn't stop the rest — and everything logs to
`logs/update-<timestamp>.log`.

## Test suite

```bash
bash tests/test-scope.sh     # scope allowlist, incl. wildcard-base-domain fix
bash tests/test-url.sh       # strict HTTP(S) URL and hostname parsing
bash tests/test-safety.sh    # STOP switch + rate ceilings
bash tests/test-labels.sh    # path-traversal / invalid-label rejection
bash tests/test-runner.sh    # unique run dirs, stage status, dependent-stage guard
bash tests/test-report.sh    # report/findings/evidence scaffold
bash tests/test-session.sh   # session manager (see note below)
bash tests/test-recon-failure-handling.sh  # recon.sh error-handling (see note below)
bash tests/test-nuclei-picker.sh           # fzf template picker (stubbed fzf, see note below)
```
`test-session.sh` automates everything about the encrypted session store
except the live interactive passphrase round-trip (right/wrong passphrase
accept/reject) — that needs a genuine controlling terminal, which is why
step 4 of Quick Start has you check it by hand once.

`test-recon-failure-handling.sh` is a regression test for a real bug found
during actual use: `recon.sh` originally wrapped its whole pipeline in a
single `{ ...many commands... } > log || EXIT_CODE=$?` block. Under
`set -e`, that pattern silently swallows a failure in any command except
the *last* one in the block, so `httpx` could crash (empty
`httpx_full.txt`) while later steps (`gau`/`katana`/`nuclei`) still ran
and the script reported `EXIT_CODE=0` — "recon complete" — despite the
probe never having worked. `recon.sh` now checks each step's actual exit
code explicitly (via `PIPESTATUS` for piped commands), distinguishes a
tool crashing from a tool running cleanly and finding zero results, stops
`katana`/`nuclei` from running on top of a failed probe, and crawls/scans
only the hosts verified live in *that* run (`live_this_run.txt`) rather
than the cumulative `live.txt`, which still exists as the historical
master list across all runs.

`test-nuclei-picker.sh` puts a fake `fzf` on `PATH` that behaves like a
real operator would (a multi-select, ESC, no match) and checks the
picker's selection-building and fallback logic against it — same
approach as faking a tool's output in `test-recon-failure-handling.sh`.
The one thing it can't automate is the real `[ -t 0 ]` interactive-
terminal gate itself, for the same reason `test-session.sh` can't
automate its passphrase round-trip: it needs a genuine controlling
terminal. Worth a 30-second manual check once, same spirit as step 4 of
Quick Start: install `fzf`, populate `$NUCLEI_TEMPLATES_DIR`, run
`recon.sh` for real, and confirm the picker actually appears before the
nuclei step and that your selection changes what nuclei runs with.

## What changed from the original scripts

- Every active module re-validates **scope independently** — none of them
  trust that `hunt.sh` or an earlier module already checked.
- The `STOP` file is checked before modules and active stages. `scan.sh` and
  `sqlmap.sh` also monitor their direct scanner child process and attempt to
  terminate it if STOP appears; this is best-effort and does not guarantee
  termination of detached descendants or every third-party tool.
- Real cookies/tokens live only in `private/sessions/` as `age` ciphertext.
  `modules/auth.sh` pipes a freshly-obtained cookie straight into
  encrypted storage — you never type it twice, and it's never written to
  disk unencrypted.
- `sqlmap.sh` and `brute.sh` are **disabled by default**
  (`config/settings.conf`).
- `hunt.sh` uses a per-target tmux session name (`hunt-<label>`), so two
  targets can't collide.
- Every run gets its own timestamped directory under `runs/<label>/`, with
  stage success/failure recorded to disk — a later stage refuses to build
  on a prerequisite that didn't actually record SUCCESS.
- `reports/<label>/` is scaffolded with `report.md` / `findings.csv` /
  `evidence-index.csv`; every finding defaults to manual review, nothing
  is auto-marked confirmed.
- Fallback tools are recommended, never auto-run.

## Still manual, by design

- Deciding a finding is real (scanners false-positive, especially sqlmap
  at higher risk levels, and reflected XSS hits).
- Turning on brute-force / SQLi testing.
- The one on-device session passphrase round-trip check above.

## Migrating from the old flat toolkit

If you're moving from the original 10-script layout: V2 is fully
self-contained and doesn't call back into the old scripts at runtime
(the one exception is `update.sh`, which will still run `~/update.sh` as
one step if that file still exists at that path). Safe to move the old
folder aside (`mv ~/pentest-toolkit ~/pentest-toolkit-old`) once you've
run the test suite here successfully. If you have old recon data worth
keeping, the path moved from `~/hunt/targets/<label>/` to
`~/hunt-v2/targets/<label>/recon/`.

## Credit

Built by Idorenyin Bassey.
[github.com/idorenyinbassey/mobile-pentest-toolkit](https://github.com/idorenyinbassey/mobile-pentest-toolkit)
