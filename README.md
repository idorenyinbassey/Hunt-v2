# Hunt Toolkit V2

![HUNT V2 logo](assets/hunt-v2-logo.png)
A safety-hardened rebuild of a 10-script pentest/bug-bounty toolkit.
HUNT V2 supports Termux on Android and native Linux installations on
Debian, Kali Linux, and Fedora. On native Linux, setup maps dependencies to the host
distribution's package manager; on Termux, the main tooling runs natively
and a Debian proot is provisioned for Caido and other tools that need a
glibc environment. The original tools and their actual options are
preserved; what's new is a scope allowlist, an emergency STOP switch,
encrypted session storage, per-run tracking, evidence scaffolding, and
gap-fill tools that are recommended (never auto-run) when a primary tool
comes up short.

HUNT V2 also includes HUNT AI, an AI-powered findings assistant with chat
and a gated agent, as a first-class part of the toolkit.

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
ai/               -- HUNT AI findings chat and gated agent (see below)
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


## Supported platforms

| Platform | Package-manager mapping | Environment |
|---|---|---|
| Termux / Android | `setup.sh` uses `pkg` | Main HUNT tooling runs natively in Termux; setup also provisions a Debian proot for Caido and Metasploit. |
| Debian | `apt-get` | Native host installation; no proot is required. |
| Kali Linux | `apt` | Native host installation; Kali is detected separately from Debian. |
| Fedora | `dnf` | Native host installation. |

The setup and update scripts recognize these four platforms. Individual
tools remain subject to upstream support, host architecture, repository
availability, and their own runtime dependencies. Some tools are optional
or may fail to install on a particular release; review the setup summary
and verify a tool is present before relying on it. Native Linux setup
uses a HUNT-managed Python virtual environment rather than disabling
distribution Python package protections.

## Quick start: native Linux (Debian / Kali / Fedora)

Use this path on a native Debian, Kali Linux, or Fedora installation.
Do not run the Termux `pkg` commands or create a Debian proot on these
systems. You need Git, internet access, sufficient free storage, and
permission to install system packages.

**Important:** native package mapping is a dry run by default.
`setup.sh` prints the package-manager commands for each mapped capability;
it does not execute those installs unless `HUNT_INSTALL_EXECUTE=1` is set.
The package helper invokes `apt-get`, `apt`, or `dnf` directly (without
`sudo`). For a normal non-root shell, copy the printed command and run it
with the appropriate privilege, such as `sudo`, then rerun `bash setup.sh`.
Do not run the entire setup script with `sudo`: its user-level tool
checkouts, Python environment, and configuration are intended to belong
to your normal account.

Install Git using the package manager for your distribution:

```bash
# Debian
sudo apt-get update
sudo apt-get install -y git

# Kali Linux
sudo apt update
sudo apt install -y git

# Fedora
sudo dnf install -y git
```

Clone the repository under your home directory and run setup:

```bash
cd ~
git clone https://github.com/idorenyinbassey/Hunt-v2.git hunt-v2
cd ~/hunt-v2
bash setup.sh
```

The installer detects the distribution, reports the mapped system
dependency commands (see the dry-run note above), configures Go and
Python tooling, and attempts to install the supported external tools.
Caido CLI and Metasploit are also handled by the native Linux setup path.
These downloads can be large. Read the final setup summary carefully:
a completed setup process does not mean every optional component
installed successfully.

Launch HUNT V2 from the repository directory:

```bash
bash hunt.sh
```

Before any active testing, configure the authorized scope:

```bash
nano config/scope.txt
```

Add only the exact domains/IPs covered by written authorization, save
the file, and then use the HUNT menu. Keep the real scope file private;
it is gitignored and must never be committed.

To update this native Linux checkout later, use the same home-directory
location created above:

```bash
cd ~/hunt-v2
git pull --ff-only origin main
bash setup.sh
bash update.sh
```

If you cloned the repository somewhere else, replace `~/hunt-v2` with
that checkout's actual directory.

Run `setup.sh` after changes to dependencies or installation behavior;
run `update.sh` for ongoing package and tool maintenance. Fedora system
packages are updated with `dnf`, while Debian and Kali use their respective
APT commands.

## Quick start: Termux / Android

This installation path is for **Termux on Android**. Run the commands
in Termux, not inside the Debian proot. You need a working internet
connection and enough free storage; setup installs a substantial set of
tools, and the Debian/Metasploit downloads can be large.

### 1. Clone the repository

If Git is not installed yet:

```bash
pkg update && pkg upgrade -y
pkg install git -y
```

Clone HUNT V2 and enter its directory:

```bash
cd ~
git clone https://github.com/idorenyinbassey/Hunt-v2.git hunt-v2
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
the Debian proot (see the Termux Debian proot section below).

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
23. HUNT AI (findings chat + gated agent)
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
  shell session. Do not paste passwords, cookies, authorization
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

Brute-force testing remains disabled by default through
`BRUTE_FORCE_ENABLED=0`. SQLmap is available directly for authorized
SQLi testing; review the program rules and testing impact before use.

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

## Termux Debian proot (Caido and other GUI/heavier tooling)

This section applies only to the **Termux / Android** installation.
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
(`pkg install fzf` on Termux, `sudo apt install fzf` on Debian/Kali,
or `sudo dnf install fzf` on Fedora) and you're at a real interactive
terminal, it now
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
One pass across everything: the platform package-manager upgrade
(`pkg` on Termux, `apt` on Debian/Kali, or `dnf` on Fedora), your
original `~/update.sh` if you still keep one
(`HUNT_ORIGINAL_UPDATE` to point elsewhere), a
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
[github.com/idorenyinbassey/Hunt-v2](https://github.com/idorenyinbassey/Hunt-v2)


## HUNT AI

Chat over scan findings, with tools the model can request but cannot configure.

    bash ai/hunt-ai.sh <label> <host> --mode findings   # no AI
    bash ai/hunt-ai.sh <label> <host>                   # ask (no tools)
    bash ai/hunt-ai.sh <label> <host> --mode agent      # runs tools

Or choose 23 in `hunt.sh`.

### Local / Cloud / Hybrid routing

The routing preference is stored privately at `private/ai/routing-preference.json`
with restrictive permissions. The default is **Hybrid**.

    bash ai/hunt-ai.sh routing-preference show
    bash ai/hunt-ai.sh routing-preference hybrid
    bash ai/hunt-ai.sh routing-preference local
    bash ai/hunt-ai.sh routing-preference cloud

- **Local** uses only the configured loopback Local provider. Every question stays Local; if Local is unavailable, HUNT stops the request.
- **Cloud** may receive any question, regardless of topic, after best-effort redaction and a fresh exact-body `SEND` confirmation. If redaction changes the question because it contains a secret or personal value, HUNT tells you before showing the Cloud preview. Review the preview before sending.
- **Hybrid** uses Local whenever a Local model is available. If no Local model is available, HUNT stops and tells you to run `hunt-ai.sh routing-preference cloud` to choose Cloud explicitly. It never silently falls back.
- Topic classification never blocks Cloud. The selected preference—not the subject of the question—determines the route.
- HUNT prints the selected provider and model before each provider request. A provider error stops that request; there is no automatic retry, provider switch or fallback.

Set a Local model with `HUNT_LOCAL_MODEL` or `--local-model`. Set a Cloud model with `--model` when the provider has no default.

| Provider | Key variable | Notes |
|---|---|---|
| groq (default Cloud provider) | GROQ_API_KEY | free tier has tight limits |
| openrouter | OPENROUTER_API_KEY | needs --model with tool support |
| gemini | GEMINI_API_KEY | free tier may use and review your data; requires --lab |
| local | none | literal loopback IP endpoint; model set with HUNT_LOCAL_MODEL or --local-model |

Manage Cloud credentials in the encrypted vault using hidden input:

    bash ai/hunt-ai.sh key set groq
    bash ai/hunt-ai.sh key status groq
    bash ai/hunt-ai.sh key remove groq

Cloud requests are limited to 100 per UTC month by default. Set `HUNT_CLOUD_MONTHLY_LIMIT`
to an integer from 1 through 1000 to change the limit.

- The AI can select and run available HUNT tools without a separate per-tool approval.
- Only Agent mode can execute tools and call `capture_request(url)` or `extract_forms(url)`; Ask mode is read-only and can list findings. Form extraction reports POST actions, named fields and likely CSRF fields. Request capture performs a scoped GET and writes a protected raw-request template; it does **not** intercept browser traffic or invent POST bodies. The agent must supply an actual POST body with SQLmap's `--data`, or use a captured raw request with `-r`.
- SQLmap accepts `--data`, `-r`, `--forms`, `--cookie` (protected cookie-file path only), `--headers`, `--level`, `--risk`, `--technique`, `--csrf-token`, `--csrf-url`, `--tamper`, `-p`, `--dbms`, and `--batch`. Defaults are `--batch --level 3 --risk 2`. Saved sessions are passed via a mode-600 temporary cookie file; cookie values are never placed in process arguments. For deeper follow-up, the agent is instructed to use level 5/risk 3 and BEUSTQ after a level-1 negative result.
- FFUF and Arjun accept a POST body through `modules/scan.sh <label> --data '<body>'`; HUNT no longer imposes an FFUF request-rate ceiling. Nuclei accepts repeated `-t <template-or-directory>` and `-severity <list>` selectors through `modules/recon.sh`. WPScan accepts the full `--enumerate <selectors>` argument and uses its file-based cookie jar when a saved session is attached.
- The scheduled/manual VulnCorp integration workflow exercises the HUNT SQLmap wrapper against the lab. It fetches `/index.php`, extracts the POST login fields, supplies the POST body to HUNT and checks HUNT's run log for an injectable username/password parameter. It does not run on ordinary pushes or pull requests. The offline regression suite separately runs a fake-SQLmap wrapper test. Its tool registry includes SQLmap and Commix; brute-force and offline hash-cracking remain manual tools. The AI provides observations and recommendations; the operator makes final decisions.
- Before each cloud request, HUNT AI displays the exact JSON request body and requires a fresh `SEND`. Declining sends nothing and does not queue the payload. Local inference needs no `SEND` and ignores environment HTTP proxies; its endpoint must be a literal loopback IP. Redaction is best-effort.
- The AI automatically reuses a saved host-bound session with compatible tools. Manual modules that support authenticated requests also reuse the workspace session by default. There is no per-invocation override — a module either has a saved session for that target or it doesn't. To deliberately test unauthenticated, remove the saved session first with `bash modules/auth.sh <target> clear`, which deletes the stored session and auth config for that target. This is a destructive operation and requires typed confirmation (`YES`), so scripted or non-interactive use must pipe it: `printf 'YES\n' | bash modules/auth.sh <target> clear`. Declining, or running it with no input, does not delete anything and exits non-zero rather than falsely reporting success.
- Model names and endpoints are in `ai/providers.json`.
