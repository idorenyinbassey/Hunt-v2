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

## Quick start (Termux / Android)

This is the clean first-time installation path. Run the commands in
**Termux**, not inside Debian. You need a working internet connection and
enough free storage; setup installs a substantial set of tools, and the
Debian/Metasploit downloads can be large.

### 1. Clone the repository

If Git is not installed yet:

```bash
pkg update && pkg upgrade -y
pkg install git -y
```

Clone HUNT V2 and enter its directory:

```bash
cd ~
git clone https://github.com/idorenyinbassey/mobile-pentest-toolkit.git hunt-v2
cd ~/hunt-v2
```

If you already have the repository cloned, do not clone it again. Update
your existing checkout instead:

```bash
cd ~/hunt-v2
git pull origin main
```

### 2. Run the installer

```bash
bash setup.sh
```

Keep Termux open and allow the installer to finish. It prepares the
workspace, installs the native Termux tools and dependencies, and sets up
a Debian proot for Caido CLI and Metasploit. This is a large installation;
Wi-Fi and sufficient storage are recommended. To also download the
full SecLists wordlist collection, run:

```bash
WORDLISTS=1 bash setup.sh
```

The installer is designed to be safe to re-run. If it reports a failed
component, read that component's message and resolve it before relying on
that tool. Do not assume every optional tool installed successfully just
because setup reached its end.

### 3. Launch HUNT V2

From the project directory, in the Termux shell:

```bash
cd ~/hunt-v2
bash hunt.sh
```

This opens the interactive HUNT V2 menu. Launch it again with
`bash hunt.sh` whenever you return to Termux. The main recon and scanning
modules run in Termux; Caido and Metasploit are separate tools inside
Debian (see the Debian section below).

### 4. Configure the authorized scope before testing

In a second Termux command prompt, or after exiting the menu, edit:

```bash
nano config/scope.txt
```

Replace the example entries with only the exact domains/IPs that the
written authorization permits you to test. Save the file before running
any active module. The real `config/scope.txt` is local and gitignored;
`setup.sh` creates it from `config/scope.txt.example` if it does not
exist. A wildcard such as `*.example.com` does not automatically include
the bare `example.com` domain, so list both when both are authorized.
Never treat possession of login credentials as permission to test a host
or endpoint.

### 5. Create/select a target workspace

Start the app and choose **1. Target workspace**. Enter a short target
label, for example `example.com`, and follow the prompts. Use that same
label for authentication, session storage, recon, scanning, and reports.

You can also use the target label directly in module commands. Keep labels
consistent; a session stored under one label will not be found under a
different label.

### 6. Log in and save an authenticated session (when authorized)

For an assessment that includes logged-in functionality, authenticate
with the program-provided test account before running authenticated
reconnaissance or scans:

- In the menu, choose **22. Login / authenticate target**.
- Enter the target label and follow the prompts for the login page URL,
  login POST URL, username/password field names, test-account credentials,
  optional CSRF field, and a URL/string that can verify a successful login.
- The script performs the login request, captures the resulting cookies,
  and passes them to the session manager.
- Set an encryption passphrase when prompted by `age`. This passphrase
  protects the saved session and is not the website password.
- Login, POST, and verification URLs must use HTTPS on the standard
  port and the same hostname. Authenticated modules refuse cleartext or
  alternate-port cookie transfer.
- The session label and host are stored inside the age-encrypted payload.
  The plaintext metadata file is only an index/display aid; editing its
  host field cannot rebind the encrypted cookie. Older sessions created
  before this binding must be recreated by logging in again.

The equivalent command is:

```bash
bash modules/auth.sh example.com login
```

Use your actual authorized target label in place of `example.com`.
`example.com` is only a documentation example, not a target to scan.

Check that the session exists and inspect its non-secret metadata:

```bash
bash core/session.sh list
bash core/session.sh show example.com
```

Verify that the saved session still works:

```bash
bash modules/auth.sh example.com test
```

The session manager asks for the encryption passphrase when decrypting.
Never paste passwords, cookies, authorization headers, or decrypted
session contents into chat, screenshots, shell history, or reports.
Sessions can expire or be revoked; verify again before an authenticated
run. The manual Session Manager's **set** action asks for an optional host
binding; leave it blank only for a generic secret that will not be accepted
by authenticated modules. Prefer the login workflow above for browser
sessions. To remove a saved session when it is no longer needed, use menu
option **2. Session manager** or:

```bash
bash core/session.sh delete example.com
```

### 7. Run reconnaissance and scanning

Public, unauthenticated discovery can be run without a saved session.
For authenticated testing, use the auth option only after a successful
login and verification:

```bash
# Public recon (no saved session required)
bash modules/recon.sh example.com

# Authenticated recon
bash modules/recon.sh example.com --auth

# Authenticated scanning (only where the module supports session cookies)
bash modules/scan.sh example.com --auth
```

You can run the same workflows from the menu: choose **3. Reconnaissance**
or **4. Authorized scanning**, then follow the prompts. Not every tool
uses browser cookies; for example, Nmap port discovery does not use a
website login session. Use only modules and request types permitted by
the program's written rules. SQL injection and brute-force testing are
disabled by default and require separate explicit configuration and
authorization.

### 8. Update the toolkit later

From the Termux shell:

```bash
cd ~/hunt-v2
git pull origin main
bash setup.sh
```

Run setup again after updates when the update changes dependencies or
adds tools. Then launch the app with `bash hunt.sh`.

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
21. SSTI testing (SSTImap)
22. Login / authenticate target (auth.sh)
23. HUNT AI (intelligence + approved execution)
0.  Exit
```

Typical flow: define and verify scope → workspace (1) → authenticate when
the assessment includes logged-in functionality (22) → recon (3) → scan
(4) → whichever in-scope vulnerability-class tools apply → evidence (7).
Public, unauthenticated discovery can be performed before login; do not
delay it merely because no session exists. For an authenticated assessment,
however, obtain and verify the intended test-account session before starting
the authenticated recon and scan stages.

### Authentication first: why sessions matter

A website or API often exposes different functionality depending on
whether a visitor is logged in and which role their account has. Without a
session, recon and scanning generally observe only the public or
unauthenticated attack surface. With a valid, authorized test-account
session, supported HTTP-based modules can examine the additional
authenticated surface: account pages, private API routes, forms, user-owned
resources, and role-restricted functionality.

This is important because some security weaknesses only become visible
after login. Examples include insecure direct object references (IDOR),
broken access control, privilege-boundary mistakes, and weaknesses in
authenticated workflows. A successful login does **not** prove that the
account is allowed to access every resource or action; testing those
boundaries is the point, and must remain within the program's rules.

#### Recommended order

1. **Confirm authorization and scope.** Read the program's written scope
   and rules. Confirm that authenticated testing, the test account, and
   the planned request volume are permitted. Configure
   `config/scope.txt` before any active testing.
2. **Create/select the target workspace.** Use menu option 1 and keep
   target labels consistent across the session manager and modules.
3. **Log in with the authorized test account.** Choose menu option 22,
   or run the command below. Follow the prompts for the login page,
   login request, field names, credentials, and verification details.
4. **Save and verify the session.** The auth flow captures the resulting
   session cookie and hands it to the session manager for encrypted
   storage. Test the saved session before relying on it.
5. **Run recon and scanning.** Start public discovery whenever useful;
   run authenticated recon and supported HTTP checks with the auth option
   enabled. Not every tool or protocol uses browser cookies.
6. **Review and report.** Validate results manually, record evidence, and
   avoid treating scanner output as a confirmed vulnerability.

Example for an authorized test account and target label:

```bash
# Collect login details and create an encrypted session
bash modules/auth.sh example.com login

# Check that the session exists and inspect its non-secret metadata
bash core/session.sh list
bash core/session.sh show example.com

# Test that the saved session still works
bash modules/auth.sh example.com test

# Run supported authenticated workflows
bash modules/recon.sh example.com --auth
bash modules/scan.sh example.com --auth
```

Use the target label that matches your workspace. Check each module's
usage if its arguments differ in your checkout. A session can expire or
be invalidated; if verification fails, log in again rather than assuming
the old cookie is still valid.

#### Benefits of logging in through auth.sh

- **Automatic session capture:** the login flow makes the configured
  login request and collects the resulting session cookie(s), avoiding
  the need to manually copy them out of browser developer tools.
- **Convenient reuse:** the encrypted session can be retrieved by
  supported modules when authenticated testing is requested.
- **Less handling of raw cookies:** the captured cookie is piped directly
  into the session manager instead of requiring the operator to paste it
  into multiple commands.
- **Encrypted at rest:** session data is stored using `age` encryption
  under `private/sessions/`, rather than as a plaintext cookie file.
- **Verification and lifecycle controls:** the session can be tested,
  listed, inspected through non-secret metadata, or deleted using the
  auth/session commands.
- **Broader assessment coverage:** authenticated routes and workflows
  can be assessed in addition to the public attack surface.

#### Limitations and risks

- **Credentials are sensitive.** Enter them only into your trusted local
  Termux session. Do not paste passwords, cookies, authorization
  headers, or decrypted session contents into chat, screenshots, issue
  reports, or shell history.
- **A cookie is a bearer credential.** Anyone who obtains a valid session
  cookie may be able to act as that account until the server expires or
  revokes it. Protect the device, encrypted session files, and passphrase.
- **Sessions expire.** Logout, password changes, server-side rotation,
  inactivity timeouts, or security controls can invalidate a saved
  session. Verify it before an authenticated run.
- **Login automation is not universal.** Multi-factor authentication,
  CAPTCHA, SSO redirects, JavaScript-heavy login flows, anti-bot
  challenges, and unusual CSRF mechanisms may require manual handling
  or may not be supported by the current prompt-driven login flow.
- **Account lockout and alerting are possible.** Incorrect credentials
  or repeated automated logins may trigger lockouts, notifications, or
  defensive monitoring. Use a program-provided test account and follow
  its rules.
- **The session may have limited permissions.** A normal user session
  does not grant administrator access, and a logged-in state does not
  authorize access to other users' data or out-of-scope endpoints.
- **Not every tool can use the session.** Cookie-based authentication
  applies to compatible HTTP workflows. For example, ordinary Nmap
  port discovery does not use browser cookies; proxy tools such as Caido
  have their own traffic/session workflows.
- **Encrypted storage is not a complete security boundary.** Anyone
  with access to the unlocked account, the passphrase, or a live
  decrypted cookie can still misuse the session. Clear sessions when
  they are no longer needed and never commit private session files.

#### Authenticated versus unauthenticated recon

Authentication should be an early prerequisite for **authenticated**
reconnaissance and scanning, not a reason to skip public discovery.
Unauthenticated recon can identify public hosts, services, pages, and
metadata without logging in. Authenticated recon can then expand the
assessment to content and routes visible to the test account. Running
both perspectives can be useful, provided each activity is permitted
by the written scope and program rules.

A practical rule: confirm scope first; perform public discovery when
useful; authenticate before testing features that require a user session;
verify the session; then run only the modules and request types that
support it. Never assume that having credentials or a valid session
expands the authorized scope.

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

Run the complete offline regression suite with one command:

```bash
bash tests/run.sh
```

The runner checks shell syntax first, then runs the individual tests below.
It skips the encrypted-session test only when either `age` or `expect`
is unavailable; install both to exercise that test as well.

Individual tests can still be run separately:

```bash
bash tests/test-scope.sh     # scope allowlist, incl. the wildcard-base-domain fix
bash tests/test-safety.sh    # STOP switch + rate ceilings
bash tests/test-labels.sh    # path-traversal / invalid-label rejection
bash tests/test-runner.sh    # unique run dirs, stage status, dependent-stage guard
bash tests/test-report.sh    # report/findings/evidence scaffold
bash tests/test-session.sh   # session manager (see note below)
bash tests/test-recon-failure-handling.sh  # recon.sh error-handling (see note below)
bash tests/test-nuclei-picker.sh           # fzf template picker (stubbed fzf, see note below)
bash tests/test-auth-hardening.sh           # auth credential handling (mocked curl/age)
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
- The `STOP` file halts every module before it starts and again before
  each active sub-step, not just at launch.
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


## HUNT AI — intelligence, workspace awareness, and approved execution

HUNT AI is a constrained analyst and workflow assistant, not a general-purpose
shell agent. Open it from the main menu:

    cd ~/hunt-v2
    bash hunt.sh
    # choose 23. HUNT AI

The HUNT AI submenu currently provides:

| Option | Capability | Behavior |
|---|---|---|
| 1 | V1 evidence analysis | Local recon analysis; optional Ollama commentary from aggregate metadata |
| 2 | Choose AI mode and configure provider | Guided Local Ollama or opt-in Cloud AI setup (Gemini, Groq, OpenRouter) |
| 3 | Propose execution plan | Calls configured provider; creates a reviewable plan only |
| 4 | Execute a plan | Requires typing APPROVE; dispatches allowlisted modules |
| 5 | V4 evidence integrity snapshot | Reads and hashes local evidence |
| 6 | V5 evidence lifecycle review | Reads local evidence and review records |
| 7 | V6 dashboard and task queue | Reads existing V1–V5 reports |
| 8 | V7 case dossier | Reads existing V1–V6 reports |
| 9 | V8 workspace discovery | Local-only workspace, scope-entry and safe session inventory |
| 10 | V8 workspace inspection | Local-only recon/URL summary for one workspace |
| 11 | V9 assessment readiness | Local-only V1–V7 report integrity and workflow-readiness review |
| 12 | V10 analyst workflow orchestration | Read-only coordination of local analyst records |
| 13 | V11 advisory assessment plan | Non-executable prioritized manual analyst tasks |
| 14 | V12 execution preflight | Local scope/STOP/tool readiness packet; no approval or execution |

### Workspace awareness — V8

V8 discovers local workspaces so operators do not need to remember every
workspace label.

Discover all local workspaces:

    bash ai/hunt-ai.sh workspaces-v8

Inspect one workspace:

    bash ai/hunt-ai.sh workspace-v8 <workspace-label>

Optionally filter URL counts to one hostname. This is a local report filter,
not an authorization decision:

    bash ai/hunt-ai.sh workspace-v8 <workspace-label> <host>

V8 inventories target workspace directories, expected recon-file presence and
line counts, parsed HTTP URL counts, query-URL counts, and hostname counts.
Reports do not expose URL paths or query values. Local scope entries are
displayed as configuration data, with an explicit warning that an allowlist
is not proof of written authorization.

The saved-session inventory reads only encrypted session filenames and
allowlisted plaintext metadata fields: label, host, payload version, and
updated-at timestamp. It never invokes age, decrypts session payloads, or
exposes cookies, tokens, passwords, or session contents. Metadata does not
prove that a session is still valid.

V8 does not require recon to discover workspaces. A workspace without recon
output can still be discovered; missing evidence is reported as unavailable.
The AI submenu uses a numbered local workspace selector for its workspace-based
operations. When an operator later asks Ollama to propose a plan, the
deterministic controller may include minimized V8 aggregates (file counts,
exact-host URL/query counts, file-age hints, and a host-bound-session boolean).
It does not send workspace labels, raw URLs, URL paths, query values, session
labels, or session secrets. A local scope check is not proof of written
authorization. The V8 inventory/inspection commands themselves make no target
requests, run no scanners, and do not invoke Ollama or create plans.

Reports are written locally:

    reports/hunt-ai-workspaces-v8.json
    reports/hunt-ai-workspaces-v8.md
    reports/hunt-ai-workspace-<label>-v8.json
    reports/hunt-ai-workspace-<label>-v8.md

### Intelligence engines V1–V7

- **V1 — Evidence inventory:** local recon-file presence, counts, exact-host
  URL counts, GF candidate counts, and tool readiness. Optional provider
  commentary receives aggregate metadata only.
- **V2 — Evidence correlation:** correlates exact-host GF candidates and URL
  evidence, deduplicates leads, and provides triage heuristics. Leads remain
  unvalidated; scores are not vulnerability severity.
- **V3 — Analyst review ledger:** stable candidate IDs and append-only review
  events: in_review, needs_more_evidence, false_positive, and
  analyst_validated. Analyst validation is an operator attestation, not
  independent verification.
- **V4 — Evidence integrity snapshot:** local SHA-256 inventory of report
  evidence files. A hash does not establish authorship or truth.
- **V5 — Evidence lifecycle:** reconciles evidence files, review references,
  and the prior V4 snapshot.
- **V6 — Analyst dashboard:** combines existing V1–V5 reports, task queue,
  timeline, and evidence lifecycle metrics. It does not refresh source reports.
- **V7 — Case dossier:** assembles existing V1–V6 reports into a structured
  case register, evidence register, and analyst task queue. Candidate cases
  remain unconfirmed.

Read-only command examples:

    bash ai/hunt-ai.sh analyze <workspace-label> <in-scope-host>
    bash ai/hunt-ai.sh analyze-v2 <workspace-label> <in-scope-host>
    bash ai/hunt-ai.sh review-v3 <workspace-label> <in-scope-host>
    bash ai/hunt-ai.sh evidence-v4 <workspace-label> <in-scope-host>
    bash ai/hunt-ai.sh evidence-v5 <workspace-label> <in-scope-host>
    bash ai/hunt-ai.sh dashboard-v6 <workspace-label> <in-scope-host>
    bash ai/hunt-ai.sh case-dossier-v7 <workspace-label> <in-scope-host>

### Provider configuration and execution boundary

Configure the OpenAI-compatible provider. For local Ollama, use
http://127.0.0.1:11434/v1 and the model installed on your device:

    bash ai/hunt-ai.sh configure

Create and inspect a proposed plan:

    bash ai/hunt-ai.sh plan <workspace-label> <in-scope-host> [--auth]

Only after reviewing the plan, request execution:

    bash ai/hunt-ai.sh execute <plan-id>

The operator must type APPROVE at the confirmation prompt. The model cannot
supply shell commands, arbitrary paths, URLs, or flags. The deterministic
controller constructs fixed arguments and revalidates current scope, evidence,
session binding, STOP state, and module eligibility. HUNT AI can dispatch only
XSStrike, Dalfox, and SSTImap through their existing HUNT wrappers.
Reconnaissance, SQLmap, and Commix remain manual menu actions.

### Safety and interpretation

- Written authorization and program rules are required for all active testing.
  A local scope allowlist is a technical guardrail, not proof of permission.
- Exact-host checks do not imply authorization for subdomains.
- Saved sessions are sensitive bearer credentials. Never share cookies,
  passwords, tokens, passphrases, or decrypted session contents.
- V1–V9 read-only reports do not prove that a target is secure or vulnerable.
  Missing data means not assessed or unavailable.
- GF matches, triage scores, analyst notes, evidence references, and hashes
  are not independent proof of a vulnerability.
- Ollama provides analysis only. Deterministic code retains control of scope,
  approvals, execution, STOP, and audit.
- HUNT AI remains experimental. Review plans and manually validate findings.

See ai/README.md for detailed command behavior, limitations, and security
boundaries.


### Assessment readiness — V9

Run a local source-consistency and workflow-readiness review:

```bash
bash ai/hunt-ai.sh readiness-v9 <workspace-label> <in-scope-host>
```

V9 checks existing V1–V7 report presence, JSON validity, schema versions,
and workspace/hostname bindings, then combines those results with a fresh
aggregate-only V8 view of local recon inventory. It reports incomplete
records separately from invalid or cross-bound source reports and suggests
deterministic next steps. It does not regenerate prior reports, refresh recon,
send target traffic, launch scanners, or invoke Ollama.

V9 is not a security verdict or authorization decision. It always reports
authorization as not assessed and does not permit active testing. Missing
reports or evidence mean the local record is incomplete, not that the target
is secure. The HUNT AI submenu exposes this workflow as option 11.

## HUNT AI V10 — Analyst Workflow Orchestration

V10 coordinates the existing V1-V9 local intelligence records into one
read-only analyst workflow. Run it from the repository root:

    bash ai/hunt-ai.sh orchestrate-v10 <workspace-label> <in-scope-host>

It consolidates candidate review states, evidence lifecycle warnings, task
counts, case totals, and V9 readiness. It writes JSON and Markdown reports
under `reports/<workspace-label>/`. The HUNT AI submenu exposes V10 as option
12. Missing source reports remain incomplete; unsafe, malformed, or
cross-bound records block reliance. V10 does not regenerate or modify its
upstream records.

V10 makes no target requests, launches no scanners, invokes no AI provider,
creates no execution plans, and makes no authorization decision. All
vulnerability leads remain unconfirmed, and active testing still requires
written authorization and HUNT's existing deterministic safety gates.


## HUNT AI V11 — Advisory Assessment Planning

Run after generating the V10 analyst workflow report:

    bash ai/hunt-ai.sh assessment-plan-v11 <workspace-label> <in-scope-host>

V11 converts V10 workflow states into a prioritized, non-executable analyst
work plan. It can queue manual candidate review, evidence collection, peer
review, evidence reconciliation, outstanding dashboard work, and a final
manual assessment checkpoint. It reads only the V10 JSON report, validates
its schema and workspace/hostname binding, and writes JSON and Markdown
outputs under reports/<workspace-label>/. Missing, unsafe, malformed, or
cross-bound V10 data blocks planning.

V11 is advisory only: it does not invoke Ollama, make target requests, launch
scanners, create executable plans, or modify V1-V10 records. Authorization
remains not assessed, candidate leads remain unconfirmed, and written
authorization plus HUNT's deterministic safety and approval gates remain
mandatory. The HUNT AI submenu exposes V11 as option 13.


## HUNT AI V12 — Execution Preflight and Approval Packet

Generate the V10 workflow and V11 advisory plan, then run:

    bash ai/hunt-ai.sh execution-preflight-v12 <workspace-label> <in-scope-host>

V12 validates the V11 report, rechecks the local scope allowlist and STOP
state, and inventories locally eligible allowlisted action pairs. It writes
JSON and Markdown reports under `reports/<workspace-label>/`. The HUNT AI
submenu exposes this workflow as option 14.

V12 does not create a provider plan, approve an action, or execute a scanner.
It reports written authorization as not assessed and requires the operator
to independently verify authorization and program rules. Local tool/evidence
availability is not permission to test. If testing is appropriate, use the
existing provider-backed plan workflow, review the exact plan, and approve
only through the existing explicit `APPROVE` gate. All deterministic scope,
STOP, session, exact-host URL, module allowlist, and single-use execution
checks remain in force.

## HUNT AI — intelligence, analyst workflow and controlled execution

The main menu's **23. HUNT AI** entry opens the HUNT AI submenu. HUNT AI
supports local Ollama and opt-in cloud inference through Gemini, Groq and
OpenRouter. Use submenu option **2** to choose Local AI or Cloud AI and follow
the guided provider setup. Cloud consent is explicit and provider/model-bound;
every cloud request still requires a minimized evidence preview and exact
`SEND` confirmation. Hybrid per-task routing is a planned extension, not an
automatic fallback.

Deterministic local code controls scope checks, STOP handling, session
binding, permitted modules, fixed arguments, audit records and the explicit
operator approval gate. HUNT AI is not a general-purpose shell agent.

The local intelligence and workflow engines provide:

- **V1–V7:** evidence analysis, candidate correlation/review, evidence
  integrity and lifecycle, analyst dashboard, and case dossier.
- **V8–V10:** workspace discovery/context, assessment readiness, and analyst
  workflow orchestration.
- **V11–V12:** advisory assessment planning and a non-executable execution
  preflight/approval packet.
- **V13–V14:** operator-maintained case/remediation lifecycle and integrated
  workspace workflow hub.
- **V15:** static architecture and release-readiness audit.

Read-only and advisory engines do not authorize testing. V12 is not an
approval mechanism. V15's static checks are not a security certification.
Written authorization must be independently verified by the operator;
the local scope allowlist is not proof of permission. Candidate leads are
not confirmed vulnerabilities. Active actions remain constrained by the
existing explicit approval and deterministic safety gates.

For commands, output locations, limitations and the full V1–V15 workflow,
see [HUNT AI documentation](ai/README.md). For V15's release gates and
interpretation, see [Release Readiness V15](docs/RELEASE_READINESS_V15.md).

## AI deployment, hardware and provider policy

HUNT V2 is experimental. Local inference is not a requirement for the deterministic toolkit workflows; operators can select local Ollama or opt-in cloud inference for constrained devices. Hybrid per-task routing and additional providers remain staged work. See [AI hardware, deployment modes and provider policy](docs/AI_PROVIDERS_AND_HARDWARE.md) for indicative hardware profiles, current implementation limits, provider notes, privacy requirements, and integration test gates. Hardware figures are planning estimates, not validated minimum specifications.
