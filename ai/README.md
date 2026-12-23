# HUNT AI — constrained approved execution

HUNT AI proposes structured actions through an OpenAI-compatible provider.
It is not a general-purpose agent and has no shell tool.

## Supported actions

- **XSStrike**: uses the workspace's `gf_xss.txt` candidates, and is offered only when its script exists at the configured `XSSTRIKE_PATH` or one of the wrapper's documented default locations.
- **Dalfox**: second XSS opinion using the same candidate list, when installed.
- **SSTImap**: detection-only checks using `recon/urls.txt`, when installed.

Reconnaissance remains a manual HUNT menu action. HUNT AI does not dispatch
recon because the existing recon workflow discovers additional hosts and
needs a separate, explicit scope-filtering design before it can be safely
automated from a single-host approval.

Before dispatch, HUNT AI creates a private temporary URL list containing
only URLs whose hostname exactly matches the approved target. It rejects
user-info and malformed URLs. Authenticated plans further require HTTPS
candidate URLs and a saved session cryptographically stored for the same
workspace label and exact login hostname.

## Read-only Intelligence Engine V1

Run an evidence analysis for a workspace and an exact in-scope hostname:

    bash ai/hunt-ai.sh analyze <workspace-label> <in-scope-host>

The command reads local recon files only. It reports file presence/readability,
line and duplicate counts, exact-host URL/query-URL counts, GF candidate counts,
and XSStrike/Dalfox/SSTImap readiness with explicit blockers. It writes
`reports/<workspace-label>/hunt-ai-intelligence-v1.md` and
`hunt-ai-intelligence-v1.json`.

The deterministic evidence record is authoritative. When the configured
Ollama-compatible provider is available, HUNT AI also asks it for a short
commentary based only on aggregate counts and readiness metadata. The provider
does not receive raw URLs, workspace paths, cookies, passwords, or session
contents. Provider commentary is marked unverified and cannot add executable
actions.

This command does not send DNS or HTTP requests to the target, crawl, scan,
perform exploit checks, or inspect authenticated sessions. If configured, it
makes a request to the selected Ollama-compatible provider using aggregate
metadata only. It does not prove that a vulnerability exists or that a target
is free of vulnerabilities. Exact-host candidate counts do not authorize
subdomains. Missing or empty evidence means "not assessed", not "secure".
No scanner is run and no execution plan is created.

## Provider Manager V1

Show the built-in provider catalog and inspect the currently configured provider:

    bash ai/hunt-ai.sh provider-manager-v1

This is a read-only, offline inventory. It does not expose API keys, contact
providers, change configuration, or verify endpoint/model availability. The local
OpenAI-compatible endpoint (Ollama is the documented example) remains the
only active inference path. Groq and OpenRouter support fixed-endpoint profile
metadata and separate encrypted credential storage, but cannot yet be selected
for inference. Gemini, Cloudflare Workers AI, and Cerebras remain catalog-only.

## Configure provider

Run:

    bash ai/hunt-ai.sh configure

Remote providers must use HTTPS; HTTP is accepted only for localhost.
The provider URL must not contain embedded credentials, query parameters,
or fragments. The provider configuration and API key are stored together
in one mode-0600 JSON file under `private/ai/provider.json`, using an
atomic replacement while a configuration lock is held. Existing legacy
split-key configurations must be reconfigured before use.

Provider redirects are rejected. Responses are limited to 1 MiB; the same
30-second overall deadline is applied to connection setup and each socket
read, rather than restarting a short timeout for every response chunk. The provider receives only the
normalized target hostname, counts of selected recon files, and the
allowlisted module/auth choices needed to form a plan. It does not receive
the workspace label, raw URLs, cookies, passwords, or decrypted session
contents. The target hostname and module availability are still disclosed
to the configured provider.

## Workflow

1. Configure the provider.
2. Create a plan:

       bash ai/hunt-ai.sh plan <workspace-label> <in-scope-host> [--auth]

3. Inspect the plan.
4. Request execution:

       bash ai/hunt-ai.sh execute <plan-id>

5. Type `APPROVE` to approve the displayed plan.

The operator must have written authorization. Each action is revalidated
against current scope, evidence, and session state. The age-encrypted session
payload contains both the workspace label and host binding; editable metadata
cannot change that binding. Authenticated URLs must use HTTPS on the standard
port and match the exact encrypted host. Sessions created before encrypted
host-binding support must be recreated through
`modules/auth.sh <label> login`. A missing or mismatched session blocks
authenticated planning and execution; it never silently falls back to
unauthenticated mode.

HUNT AI refuses concurrent executions for the same workspace. Plans are
single-use. The configured `HUNT_STOP_FILE` path is passed consistently
to dispatched modules. Each existing module retains its own active-operation
confirmation and per-URL scope checks.

## Security boundary

The model may return only JSON containing a summary and up to three
allowlisted module/auth pairs. The controller builds fixed argument arrays;
model-generated commands, URLs, paths, and flags are never executed.
Provider text is stripped of terminal control characters before display.

SQLmap, Commix, and recon remain manual-only. HUNT AI is experimental:
inspect every plan and manually validate scanner alerts.

## Read-only Intelligence Engine V2

Run deterministic evidence correlation for an existing workspace:

    bash ai/hunt-ai.sh analyze-v2 <workspace-label> <in-scope-host>

V2 correlates exact-host GF candidates with `urls.txt` and with other GF
categories. It deduplicates candidate URLs, reports query parameter names
without extracting their values, ranks leads for manual review, and provides
category-specific remediation guidance. Reports are saved locally as
`hunt-ai-intelligence-v2.json` and `hunt-ai-intelligence-v2.md` under the
workspace report directory.

The triage score and high/medium/low priority are evidence-review heuristics,
not vulnerability severity or exploit probability. Every lead is explicitly
marked `unvalidated_candidate` with vulnerability confidence
`unconfirmed`. A GF match is not proof of a vulnerability. Candidate URLs
are retained in the local report for operator review but are not sent to
Ollama. V2 does not invoke the model, send target traffic, execute scanners,
create execution plans, or approve testing. Scope is still checked for the
exact requested hostname; subdomains require separate authorization.


## Read-only Intelligence Engine V3 — analyst evidence review

First generate the review register from current V2 candidates:

    bash ai/hunt-ai.sh review-v3 <workspace-label> <in-scope-host>

Each candidate receives a stable 16-character ID. The report is saved locally
as `hunt-ai-validation-v3.json` and `hunt-ai-validation-v3.md` under the
workspace report directory. The separate `hunt-ai-validation-v3-ledger.json` ledger
retains append-only analyst review events across runs.

Record a review event:

    bash ai/hunt-ai.sh record-review-v3 <workspace-label> <in-scope-host> <candidate-id> <status> <reviewer> "<note>" [evidence-reference ...]

Supported statuses are `in_review`, `needs_more_evidence`, `false_positive`,
and `analyst_validated`. A false-positive decision requires a reason.
`analyst_validated` requires a meaningful note and at least one evidence
reference. Evidence references point to material retained by the operator;
the ledger does not copy raw request/response bodies, credentials, cookies,
or other secrets. Keep evidence files private and redact sensitive values.

The ledger is bound to the exact workspace and hostname, uses a file lock,
atomic mode-0600 writes, rejects symlinks, and preserves prior review events.
A candidate ID must still exist in the current exact-host V2 evidence before
a review can be recorded. If its evidence changes and its stable ID changes,
it is treated as a different candidate.

An `analyst_validated` status means only that the named analyst recorded a
manual-validation attestation and evidence reference. HUNT AI does not
independently verify that claim or label it as independently confirmed.
V3 performs no target requests, scanner execution, Ollama calls, or approval
decisions. Written authorization is still required for any separate testing.


## Read-only Intelligence Engine V8 — workspace awareness and context inventory

Discover local workspaces, local scope entries, and safe session metadata:

    bash ai/hunt-ai.sh workspaces-v8

Inspect one workspace's recon inventory and URL host counts:

    bash ai/hunt-ai.sh workspace-v8 <workspace-label>

Optionally provide a hostname to report exact-host URL counts:

    bash ai/hunt-ai.sh workspace-v8 <workspace-label> <host>

The optional host is only a local report filter. It does not perform a scope
authorization decision and does not authorize active testing.

V8 discovers workspace directories under targets/, reports the presence and
line counts of expected recon files, and summarizes valid HTTP URL counts,
query-URL counts, and hostname counts. For `httpx_full.txt`, V8 extracts the leading URL
token from standard httpx output lines and ignores trailing status/title/
technology metadata. URL-oriented files also receive a content state:
`populated`, `empty`, or `unparseable`; this describes local file parsing,
not target health or vulnerability status. Reports intentionally omit raw URL
paths and query values. Workspace labels are treated as local directory names,
not proof of ownership or permission.

V8 reads config/scope.txt as local configuration and displays its entries with
a warning that the allowlist is not proof of written authorization. It does
not infer permission from the existence of a target workspace or scope entry.

The session inventory lists encrypted session filenames and reads only these
allowlisted plaintext metadata fields: label, host, payload_version, and
updated_at. It never invokes age, decrypts the encrypted payload, or reads
cookies, tokens, passwords, or session contents. Metadata cannot establish
whether a session is valid, current, or usable.

V8 does not require a prior recon run. Workspaces without recon data remain
discoverable and missing files are marked not available. File modification
times and age-in-days are included as review hints; they do not prove when
evidence was collected or whether it is trustworthy.

The HUNT AI menu now offers a numbered local workspace selector for analysis,
planning, evidence review, dashboards, case dossiers, and V8 inspection. The
selected workspace label remains local to the controller. When an operator
creates an AI plan, the controller adds minimized V8 context to the provider
request: workspace/recon-directory presence, per-file counts, exact-host URL
and query counts, file-age hints, and a boolean indicating whether a saved
session is present and host-bound. It does not send the workspace label, raw
URLs, URL paths, query values, session labels, cookies, tokens, passwords,
decrypted session contents, or the local scope file. The normalized selected
hostname and allowlisted action availability remain part of the existing plan
context. A local scope check is not represented as proof of written
authorization. The deterministic controller still validates scope, session
binding, module eligibility, STOP, and explicit operator approval.

The inventory and inspection commands themselves make no target requests,
execute no scanners, do not invoke Ollama, and create no execution plan.
Reports are saved to:

- reports/hunt-ai-workspaces-v8.json
- reports/hunt-ai-workspaces-v8.md
- reports/hunt-ai-workspace-<label>-v8.json
- reports/hunt-ai-workspace-<label>-v8.md

The HUNT AI submenu exposes workspace discovery as option 9 and workspace
inspection as option 10. The complete offline regression suite includes
tests/test-hunt-ai-intelligence-v8.sh.


## Read-only Intelligence Engine V9 — assessment readiness and source consistency

Run a local readiness review for one workspace and exact in-scope hostname:

    bash ai/hunt-ai.sh readiness-v9 <workspace-label> <in-scope-host>

V9 checks whether the existing V1-V7 JSON reports are present, parseable,
schema-versioned, and bound to the requested workspace and hostname. It
rebuilds a minimized V8 workspace view from current local recon files and
combines aggregate URL counts, analyst review states, evidence lifecycle
metrics, and dashboard/dossier counts into one readiness report.

V9 distinguishes incomplete local records from malformed, unsafe, or
cross-bound source reports. It proposes deterministic next steps such as
generating missing reports, reviewing changed evidence, or continuing manual
candidate review. It does not silently regenerate earlier reports, refresh
recon, or treat missing evidence as a clean result.

The report is saved as
`reports/<workspace-label>/hunt-ai-assessment-readiness-v9.json` and
`hunt-ai-assessment-readiness-v9.md`. It contains aggregate context only;
raw URLs, paths from candidate URLs, query values, and session labels are not
copied into the readiness summary.

V9 is a workflow-record preflight, not a vulnerability assessment,
authorization decision, or permission to test. The report always marks
authorization as `not_assessed` and active testing as not permitted by the
report. It makes no target requests, launches no scanners, invokes no Ollama
provider, and creates no execution plan. Written authorization and all
existing deterministic scope, STOP, module, and explicit approval gates
remain mandatory.

## Read-only Intelligence Engine V10 — analyst workflow orchestration

Run the unified local analyst workflow for one workspace and exact in-scope hostname:

    bash ai/hunt-ai.sh orchestrate-v10 <workspace-label> <in-scope-host>

V10 coordinates existing V1-V9 records into a single deterministic analyst
workflow report. It combines V2 candidate leads with V3 review states, V4/V5
evidence lifecycle indicators, V6 task counts, V7 case totals, and V9 readiness
state. It assigns workflow states such as `awaiting_review`,
`evidence_required`, `peer_review`, and `closed_false_positive`; these are
workflow states, not vulnerability verdicts.

V10 validates source JSON size, schema version, workspace/hostname binding,
symlink status, and the nested structures it consumes. Unsafe, malformed,
cross-bound, or malformed-nested sources block workflow reliance. Missing
reports remain explicitly incomplete. V10 does not regenerate or modify
upstream reports, the V3 ledger, or V4/V5 evidence records.

The JSON and Markdown outputs are saved as
`reports/<workspace-label>/hunt-ai-analyst-workflow-v10.json` and
`hunt-ai-analyst-workflow-v10.md`. The HUNT AI submenu exposes this as option
12.

V10 is read-only: no target requests, scanner execution, Ollama/provider calls,
plan creation, or model-controlled actions. Authorization remains
`not_assessed`; active testing is not permitted by the report. Written
authorization and existing deterministic scope, STOP, module, and explicit
approval gates remain mandatory.


## Read-only Intelligence Engine V11 — advisory assessment planning

Generate the V10 analyst workflow report first, then run:

    bash ai/hunt-ai.sh assessment-plan-v11 <workspace-label> <in-scope-host>

V11 reads only reports/<workspace-label>/hunt-ai-analyst-workflow-v10.json.
It validates file safety, size, schema, exact workspace/hostname binding,
workflow state, and the nested task records it consumes. It turns V10 states
into a prioritized manual analyst work plan, including candidate review,
additional evidence collection, peer review, evidence reconciliation,
dashboard follow-up, and a final manual review checkpoint.

The report is saved as
reports/<workspace-label>/hunt-ai-assessment-plan-v11.json and
hunt-ai-assessment-plan-v11.md. The HUNT AI submenu exposes V11 as option 13.

V11 is advisory and non-executable. It does not make target requests, launch
scanners, invoke Ollama, create execution plans, or modify V1-V10 records.
Missing, unsafe, malformed, or cross-bound V10 data blocks planning.
Authorization remains not assessed; candidate leads remain unconfirmed.
Written authorization and existing deterministic scope, STOP, module, and
explicit approval gates remain mandatory.


## Read-only Intelligence Engine V12 — execution preflight and approval packet

Generate the V11 advisory assessment plan first, then run:

    bash ai/hunt-ai.sh execution-preflight-v12 <workspace-label> <in-scope-host>

V12 validates the V11 report's schema, workspace/hostname binding, non-executable
flags, and analyst-task structure. It then rechecks the local scope allowlist,
STOP state, and locally eligible allowlisted module/action pairs. It writes
`reports/<workspace-label>/hunt-ai-execution-preflight-v12.json` and
`hunt-ai-execution-preflight-v12.md`. The HUNT AI submenu exposes V12 as
option 14.

V12 is a review packet, not an approval mechanism. It never invokes Ollama,
creates an execution plan, requests target traffic, launches scanners, or
approves an action. A locally eligible action only means that the relevant
tool and local candidate evidence appear available; it does not mean testing
is authorized or appropriate. Written authorization and program rules must
be independently verified by the operator. The next step, if appropriate,
is to create a fresh plan through the existing provider-backed plan command,
review its exact actions, and use the existing explicit `APPROVE` execution
gate. HUNT's deterministic controller and each module continue to enforce
scope, STOP, session binding, exact-host URLs, fixed module arguments, and
single-use execution.

V12 always reports authorization as `not_assessed`, approval as false, and
execution as not started. It cannot approve its own proposal. Missing,
unsafe, malformed, or cross-bound V11 input; a failed scope recheck; or an
active/unreadable STOP condition blocks the preflight packet.


## HUNT AI V13 — case management, remediation tracking and reporting

V13 builds on the V3 candidate register and can display workflow context from
V10-V12. First generate the current V3 candidate register:

    bash ai/hunt-ai.sh review-v3 <workspace-label> <in-scope-host>

Open a case for a candidate, then advance it through the controlled lifecycle:

    bash ai/hunt-ai.sh case-update-v13 <workspace-label> <in-scope-host> <candidate-id> open <owner> "<note>"
    bash ai/hunt-ai.sh case-update-v13 <workspace-label> <in-scope-host> <candidate-id> remediation_planned <owner> "<note>"
    bash ai/hunt-ai.sh case-update-v13 <workspace-label> <in-scope-host> <candidate-id> remediation_in_progress <owner> "<note>"
    bash ai/hunt-ai.sh case-update-v13 <workspace-label> <in-scope-host> <candidate-id> ready_for_verification <owner> "<note>"
    bash ai/hunt-ai.sh case-update-v13 <workspace-label> <in-scope-host> <candidate-id> remediated_verified <reviewer> "<verification note>" <evidence-reference>

Generate the combined case/remediation report:

    bash ai/hunt-ai.sh case-report-v13 <workspace-label> <in-scope-host>

Supported case states are `open`, `remediation_planned`,
`remediation_in_progress`, `ready_for_verification`,
`remediated_verified`, `accepted_risk`, and `false_positive`.
Transitions are checked against the previous recorded state. A verified
remediation requires at least one evidence reference; risk acceptance and
false-positive dispositions require a meaningful rationale. The append-only
case ledger is workspace- and exact-host-bound, protected by a file lock, and
written atomically with private permissions. New events must reference a
candidate ID still present in the current V3 register.

V13 writes `hunt-ai-case-ledger-v13.json`,
`hunt-ai-case-remediation-v13.json`, and
`hunt-ai-case-remediation-v13.md` under the workspace report directory.
The report incorporates available V10-V12 workflow states as context without
modifying those source records. The HUNT AI submenu exposes V13 as option 15.

Case status, remediation notes, owners, and evidence references are
operator-supplied records. HUNT does not independently verify a remediation,
the referenced evidence, or the truth of a candidate. Candidate vulnerability
status remains `unconfirmed`; a remediation workflow entry is not a finding
verdict. V13 makes no target requests, launches no scanners, invokes no Ollama
provider, creates no execution plan, and grants no approval. Written
authorization and the existing deterministic execution gates remain
mandatory.


## HUNT AI V14 — Integrated Workspace Hub

Open the local workflow hub for one workspace and exact hostname:

    bash ai/hunt-ai.sh workspace-hub-v14 <workspace-label> <in-scope-host>

V14 checks the presence, JSON validity, schema version, and workspace/hostname
binding of existing V1–V7 and V9–V13 reports. It summarizes which workflow
artifacts are available, missing, or require attention, then recommends the
next deterministic local workflow command. It writes a JSON and Markdown
snapshot under reports/<workspace-label>/ and is exposed as option 16 in the
HUNT AI menu.

V14 does not regenerate upstream reports, alter V13 case events, invoke
Ollama, make target requests, launch scanners, create execution plans, or
approve testing. A matching report is only structurally available; it is not
proof that its contents are true. Authorization remains not assessed.

Rerun the hub after generating missing upstream reports to refresh the local
status snapshot. V14 is an integration layer over V1–V13, not a replacement
for their individual review steps or the explicit execution approval boundary.

## HUNT AI V15 — final architecture and release-readiness audit

Run the local static architecture audit:

    bash ai/hunt-ai.sh release-readiness-v15

V15 checks that the V1–V14 implementation files and individual regression
tests exist, that the V1–V14 tests are registered in the offline suite, and
that key CLI/menu integration and safety-boundary markers remain present.
It writes a JSON and Markdown report under
`reports/hunt-ai-release-readiness-v15/`. The HUNT AI menu exposes it as
option 17.

A clean static audit reports
`static_checks_passed_operator_review_required`, not a release certification.
Missing or unsafe source files, absent routes, missing tests, or missing
boundary markers block the audit. Static marker checks are regression
tripwires only; they do not prove runtime security or replace code review.

V15 does not contact targets, invoke Ollama, launch scanners, create plans,
or grant approvals. Authorization remains `not_assessed`. The audit does
not run the regression suite, verify GitHub Actions, or inspect the Termux
device. Release readiness still requires the complete offline test suite,
green CI for the exact reviewed commit, operator review, and post-merge
Termux verification.

## Hardware, cloud providers and experimental status

HUNT V2 is experimental. Ollama is the currently documented local-provider path. The project is designed to support constrained devices without requiring local LLM inference for its deterministic workflows; cloud providers and hybrid routing are staged architecture goals, not a claim that every provider adapter is already implemented or tested.

See [AI hardware, deployment modes and provider policy](../docs/AI_PROVIDERS_AND_HARDWARE.md) for indicative (unvalidated) hardware planning profiles, free/freemium provider candidates, cloud privacy and cost requirements, and the staged integration plan. Do not send sensitive workspace evidence to a remote endpoint unless the exact data disclosure and provider terms are acceptable. The future cloud implementation must enforce explicit opt-in, minimization, secret/session exclusion, and no silent paid fallback.

Regardless of provider, model output remains advisory. Scope, written-authorization responsibility, STOP, session binding, fixed arguments, module allowlists, audit records, and explicit operator approval remain deterministic HUNT controls.


## Provider Manager V2 — legacy private API-key file

V2 introduced the permission-restricted `private/ai/provider.secret` file
(mode 0600 in a mode-0700 directory). This historical format is not encrypted
at rest and is retained only for explicit migration compatibility. New keys
must use the V3 encrypted vault below. Do not use the legacy
`provider-key-set` workflow for new credential storage; it is now a deprecated
alias for the encrypted-vault command. Existing V2 files can be migrated with
`provider-vault-import-legacy` after reviewing the source and confirming
`MIGRATE`.

## Provider Manager V3 — age-encrypted credential vault

The encrypted vault is stored at `private/ai/provider-vault.age`. It uses
the existing `age` passphrase-encryption tool already used by HUNT's session
store. HUNT does not implement its own cryptography.

Commands:

    bash ai/hunt-ai.sh provider-vault-set
    bash ai/hunt-ai.sh provider-vault-status
    bash ai/hunt-ai.sh provider-vault-unlock
    bash ai/hunt-ai.sh provider-vault-lock
    bash ai/hunt-ai.sh provider-vault-clear

The API key is entered through hidden terminal input. The `age` process
collects the vault passphrase directly from the controlling terminal; the
passphrase is not passed in argv, environment variables, shell history, or
HUNT logs. Vault writes use a private directory, mode-0600 ciphertext,
a lock file, atomic replacement, symlink checks, and authenticated encryption.
Wrong passphrases and damaged ciphertext fail closed.

Run `provider-vault-set` again to rotate the selected local provider key; HUNT unlocks the current vault and age prompts for the replacement encryption passphrase. If `configure` is run with a blank key while either the encrypted vault or legacy `provider.secret` exists, it aborts before changing the provider configuration. Clear the encrypted key with `provider-vault-clear`, clear the legacy file with `provider-key-clear`, or explicitly migrate the legacy file before configuring a no-key provider.

The vault is **locked between commands**. `provider-vault-unlock` verifies
the passphrase and ciphertext for that command only; it does not create a
persistent unlocked session. During a provider request, HUNT decrypts the
credential for that operation and does not write a plaintext cache.
`provider-vault-lock` confirms the default locked state. Python cannot
guarantee erasure of every immutable in-memory string copy; the design limits
credential lifetime and avoids persistent plaintext caching but is not a
hardware-backed secret enclave.

To migrate an existing V2 plaintext `private/ai/provider.secret` file:

    bash ai/hunt-ai.sh provider-vault-import-legacy

The command requires typing `MIGRATE`, encrypts the key first, and only then
removes the legacy file. Deleting a file does not guarantee physical erasure
from flash storage, snapshots, or backups. Do not use this migration command
if the source file is not the intended provider key. The older
`provider-key-set` command is retained as a deprecated alias for encrypted
storage. `provider-key-clear` removes a legacy plaintext file when one exists;
otherwise it delegates to the encrypted-vault clear operation.

The local Ollama profile and its encrypted credential vault remain
separate from cloud profile metadata and the cloud encrypted credential vault.
Cloud profile/key setup is supported for Groq and OpenRouter only; cloud
inference and cloud fallback remain disabled. Provider IDs are encrypted
inside each vault; inventory does not decrypt either vault. A missing `age`
binary, unsafe path, wrong passphrase, or decryption failure blocks credential
access; HUNT never falls back to plaintext.

Threat-model limits: a strong unique passphrase is essential because an
attacker with a copy of the ciphertext can attempt offline guesses.
There is no meaningful offline lockout: an attacker can copy the ciphertext
and bypass any on-device retry counter. Use a strong, unique passphrase.
Device compromise while the vault is unlocked, malware with access to the HUNT
process, terminal capture, memory inspection, or insecure backups can expose
credentials. Android/device encryption and a strong device lock remain
recommended. Gemini, Groq and OpenRouter profile metadata and encrypted credentials
can be configured; cloud inference is opt-in and guarded by versioned consent. All deterministic scope,
written-authorization, STOP, and approval controls remain local.

## Cloud provider setup and guarded inference

HUNT can store fixed-endpoint profile metadata for three cloud providers:

- **Google Gemini** — `https://generativelanguage.googleapis.com/v1beta`
- **GroqCloud** — `https://api.groq.com/openai/v1`
- **OpenRouter** — `https://openrouter.ai/api/v1`

Configure a profile using the provider's exact model ID:

    bash ai/hunt-ai.sh provider-cloud-profile-set groq
    bash ai/hunt-ai.sh provider-cloud-profile-set openrouter

The command asks for the model ID and requires the exact word `CONFIGURE`.
It writes only non-secret metadata to `private/ai/provider-profiles.json`.
Provider endpoints are fixed in HUNT; arbitrary remote endpoints cannot be
entered through this workflow.

Enter a cloud API key through hidden terminal input after configuring its
profile:

    bash ai/hunt-ai.sh provider-cloud-key-set groq
    bash ai/hunt-ai.sh provider-cloud-key-set openrouter

Cloud credentials are encrypted in the separate
`private/ai/provider-cloud-vault.age` file. The existing local Ollama
credential vault at `private/ai/provider-vault.age` is not reused or
modified by cloud credential commands. Check the cloud vault without
decrypting it:

    bash ai/hunt-ai.sh provider-cloud-vault-status
    bash ai/hunt-ai.sh provider-cloud-profile-list

Rotate a cloud key by running `provider-cloud-key-set <provider-id>` again.
Remove a cloud key with:

    bash ai/hunt-ai.sh provider-cloud-key-clear <provider-id>

The profile and key commands themselves make no network requests. They do
not validate a key, model availability, account eligibility, free quota, or
provider billing state. Free/freemium terms and model access can change; check
the provider's current dashboard and terms.

### Guided Local / Cloud setup

From the main menu choose **23. HUNT AI**, then **4. AI settings** in
the operator-focused AI menu. Internal Intelligence Engine version labels are
kept out of the normal operator interface; the underlying capabilities remain
available through the grouped evidence, findings, workspace and readiness
workflows.

- **Local AI:** HUNT first asks to revoke any active cloud consent using the
  exact phrase `DISABLE CLOUD`, then opens the existing local provider setup.
  The local provider URL must be loopback (for example Ollama at
  `http://127.0.0.1:11434/v1`).
- **Cloud AI:** choose Gemini, Groq or OpenRouter; enter the exact model ID;
  confirm profile creation with `CONFIGURE`; enter the API key through hidden
  terminal input; then review the cloud disclosure and explicitly type
  `ENABLE CLOUD` to grant versioned consent.
- If any step is cancelled or fails, the wizard stops. Cloud consent is not
  enabled by profile creation or key storage alone.

Cloud inference uses the guarded request pipeline. Every request displays a
minimized evidence preview and requires the exact word `SEND` from the
controlling terminal. Cookies, tokens, credentials, encrypted session
contents, raw URLs, URL paths and local paths are excluded. The current local
limits are 10 requests per UTC month, 2048 output tokens per request and a
20-second timeout, with no automatic retries. These are local request limits,
not a provider billing cap; no monetary spending ceiling is configured and
provider charges may apply. OpenRouter provider-level fallback is disabled
for HUNT requests. Provider outages and quota errors do not silently switch
providers.

The offline tests cover provider request construction, consent binding,
minimization, transport bounds, cancellation, budget exhaustion and failure
handling. They do not make live provider requests or verify a user's live
account quota or billing status. Local scope, written-authorization
responsibility, scanner approval and STOP controls remain deterministic and
independent of cloud model output.


### Hybrid routing foundation — V1

Hybrid Routing V1 introduces a deterministic, metadata-only task policy in
`ai/hybrid_router.py`. It classifies tasks into local-only, local-preferred
and explicitly cloud-eligible groups. Local is the default whenever available.
Sensitive credential, session, raw-URL and authenticated-evidence tasks are
local-only. Unknown or newly introduced task names fail closed and are never
cloud eligible by default.

This first milestone decides a route only; it does not invoke a provider,
load evidence, unlock credentials, reserve budget, or perform network I/O.
Cloud routing requires an explicitly cloud-eligible task, the operator's
explicit Cloud preference, current provider/model-bound consent, and a
separate exact `SEND` confirmation. The existing cloud preview, budget,
transport, STOP and deterministic execution gates remain mandatory. No
automatic provider switching or local/cloud fallback is implemented.

Run the offline policy test with:

    bash tests/test-hybrid-router.sh

### Hybrid routing controller integration — V2

The V2 controller integration connects the deterministic policy in
`hybrid_router.py` to the two existing model-backed controller workflows:

- `plan` is classified as `model_assisted_classification`. With an
  explicitly selected and consented Cloud profile, it may proceed only to
  the existing minimized evidence preview and exact `SEND` gate.
- `analyze` is classified as `recon_summary`. It remains local-preferred;
  selecting Cloud does not make this task cloud-eligible.

The controller checks whether a safe loopback Local provider profile is
configured using metadata only. This is not a provider health check and does
not decrypt credentials or make network requests. A configured but
unreachable Local provider fails normally; HUNT never silently switches to
Cloud. If no Local provider is configured, local-preferred or unknown tasks
are blocked rather than promoted to Cloud.

Each controller call must provide an explicit task class. Unknown task names
fail closed. Credential, session, raw-URL, authenticated-evidence and secret
exposure task classes remain local-only. The route and policy reason are
printed before provider execution. A Cloud route decision is only
`cloud_pending_send`; the existing cloud transfer pipeline still performs
the evidence preview, exact `SEND`, budget, vault, bounded transport and
STOP checks. The router itself does not invoke a provider or load evidence.

### Hybrid routing operator preferences — V3

V3 adds a persistent operator-selected preference, stored separately from
provider profiles and consent in `private/ai/routing-preference.json`.
The file is versioned, permission-restricted, written atomically and protected
against symlinked state. The default when no preference has been saved is
`auto`.

Choose or inspect the preference from the AI settings menu, or use:

    bash ai/hunt-ai.sh routing-preference show
    bash ai/hunt-ai.sh routing-preference local
    bash ai/hunt-ai.sh routing-preference cloud
    bash ai/hunt-ai.sh routing-preference auto

- **Local** routes supported tasks to the configured loopback provider and
  blocks when Local is unavailable. It never uses Cloud.
- **Cloud** permits only explicitly cloud-eligible task classes. A configured
  provider profile is not enough: current provider/model-bound consent,
  minimized evidence preview, exact `SEND`, budget, vault, transport and STOP
  checks remain mandatory. Selecting Cloud does not enable consent.
- **Auto** prefers Local when available. It does not silently fall over to
  Cloud when Local is absent or fails.

Local-only sensitive task classes remain local regardless of preference.
Unknown tasks remain blocked. No provider health checks, automatic retries,
provider switching or fallback are introduced. Scanner scope,
written-authorization responsibility, execution approval, fixed module
arguments and STOP behavior are unchanged.

Run the offline routing tests with:

    bash tests/test-hybrid-router.sh
    bash tests/test-hybrid-controller.sh
    bash tests/test-routing-preferences.sh

Run the controller integration tests with:

    bash tests/test-hybrid-router.sh
    bash tests/test-hybrid-controller.sh
