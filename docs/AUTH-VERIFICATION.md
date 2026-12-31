# Authentication verification matrix

This document records the authentication transport used by each HUNT wrapper and the level of verification currently available.

| Tool | Auth mechanism | Verification |
|---|---|---|
| Recon (httpx/katana) | Katana: `-H <file>`; httpx uses its own `-sf` option | **Live-verified**: real Katana v1.4.0 against a local HTTP server; cookie observed server-side. |
| Nuclei | `-H <file>` | **Live-verified**: real Nuclei v3.3.4 against a local HTTP server; cookie observed server-side. |
| SQLmap | `--live-cookies <file>` | **Live-verified**: real sqlmap 1.10.12 against a local HTTP server; cookie observed on requests with this option used alone (no `--cookie`). |
| XSStrike | `--headers <value>`, supplied through `runpy.run_path` after setting in-process `sys.argv` | **Live-verified** by the operator's earlier local-server test. Process-argument privacy is separately confirmed: the in-process `sys.argv` value does not alter the real OS process argv. |
| Dalfox | `--cookie-from-raw <file>` | **Live-verified** by the operator's earlier real-tool/local-server test; flag presence was also confirmed with Dalfox v2.11.0 help. |
| Commix | `--live-cookies=<file>` | **Live-verified** by the operator's local-server test; cookie observed on all 12,193 requests. |
| SSTImap | `-C/--cookie <value>`, supplied through `runpy.run_path` and in-process `sys.argv` | **Live-verified** by the operator's local-server test; cookie observed in essentially every outgoing request. |
| FFUF | `-request <raw-request-file>` | **Live-verified** by the operator's earlier real ffuf v2.1.0/local-server test; cookie observed server-side. |
| Arjun | `-i <raw-request-file>` | **Live-verified** by the operator's earlier real Arjun/local-server test; cookie observed server-side. Arjun's `arjun/core/importer.py` documents raw-request auto-detection despite terse `--help` wording. |
| WPScan | `--cookie-jar <file>` (Netscape-format jar) | **Source-confirmed; live verification pending**. `modules/wpscan.sh` uses this option, but `setup.sh` does not install WPScan; it must be installed separately (the wrapper comment gives `gem install wpscan`). No real WPScan/local-server run was performed for this verification. |
| curl-tools | `-H "@<file>"` (curl reads header lines from the named file) | **Live-verified** by the operator's real curl 8.5.0/local-server test; cookie observed server-side. This is a header-file mechanism, **not** `-b` and not a cookie jar. |

## Regression-test coverage

- `tests/test-auth-tool-wrappers.sh` adds fake-binary checks for Dalfox, XSStrike, Commix, SSTImap and curl-tools. It checks authenticated and unauthenticated wrapper paths, captures argv, and inspects the auth file or in-process header/cookie value passed to the fake tool. For XSStrike and SSTImap, the cookie necessarily exists in Python's in-process `sys.argv`; the test checks that it is absent from the real OS process command line (`/proc/self/cmdline`).
- `tests/test-scan-ffuf.sh` adds raw-request-content assertions for FFUF and Arjun using the existing fake executables.
- These regression tests are **written but unexecuted** in the authoring environment. They do not emulate the real scanners' network behavior. Run `bash tests/run.sh` on Termux to execute them.
- WPScan remains source-confirmed only until a real WPScan run against a local HTTP server confirms server-side cookie receipt.
