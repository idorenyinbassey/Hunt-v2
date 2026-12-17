# HUNT AI — approved execution and report analysis

HUNT AI has two separate modes:

- **Analyze**: deterministic, local, read-only triage of saved report CSV files.
- **Plan / execute**: optional provider-assisted proposals dispatched only through fixed, approved HUNT module wrappers.

## Read-only report analysis

Run:

    bash ai/hunt-ai.sh analyze <target-label>

The analyzer reads only:

- `reports/<label>/findings.csv`
- `reports/<label>/evidence-index.csv`

It creates a private JSON summary under `private/ai/analysis/`. It groups likely duplicates using title, asset and endpoint; ranks by the severity already recorded by the operator; checks whether evidence references and reproduction descriptions are present; and recommends manual review steps.

It does **not** make network requests, invoke scanners, read session files, send report contents to a provider, or alter the original report. Sensitive-looking values are redacted before appearing in the generated summary. Output files are mode 0600 and the private analysis directory is mode 0700.

The analyzer does not prove a finding, independently validate severity, or automatically label anything a false positive. A finding without evidence is marked `insufficient-evidence`; all other entries remain `human-review-required`. Duplicate grouping is a review aid, not an instruction to delete records.

## Current supported execution actions

- recon: dispatches modules/recon.sh <domain> <label> [--auth].
- xsstrike: dispatches modules/xsstrike.sh <label> [--auth], only when
  the existing gf_xss.txt candidate file is non-empty.
- dalfox: dispatches modules/dalfox.sh <label> [--auth] as a second XSS opinion,
  only when gf_xss.txt is non-empty and Dalfox is installed.
- sstimap: dispatches modules/sstimap.sh <label> [--auth] in detection-only
  mode against recon/urls.txt when SSTImap is installed. The wrapper does not
  enable interactive or OS-shell exploitation.

SQLmap and Commix remain manual-only in this AI execution controller.

The controller validates target scope before planning and again before
execution. Authenticated actions require explicit --auth planning intent
and an existing saved session for the same label. Session contents are
never read by the AI controller.

## Provider configuration and execution workflow

Run `bash ai/hunt-ai.sh configure`. Remote provider URLs must use HTTPS;
HTTP is allowed only for localhost. API keys are stored in
`private/ai/provider.key` with mode 0600. Provider configuration, plans,
and audit records are private and gitignored.

1. Configure the provider.
2. Run `bash ai/hunt-ai.sh plan <label> <in-scope-domain> [--auth]`.
3. Inspect the proposed plan.
4. Run `bash ai/hunt-ai.sh execute <plan-id>`.
5. Type `APPROVE` to approve the exact plan.

Plans are single-use. Existing module-level scope, STOP and confirmation
checks remain in force. A failed action stops the remaining plan.

## Security boundary

The execution model may return only a JSON proposal with a module name,
auth boolean, and human-readable reason. The controller validates these
against a fixed allowlist and constructs argument arrays itself. No
model-generated shell text, command, URL, path, or flag is executed.

The provider receives target metadata and selected reconnaissance file
counts, not cookies, passwords, decrypted session data, or raw URL lists.
Treat provider prompts and target metadata as disclosed to that provider.

HUNT AI remains experimental. Inspect every plan, follow written
authorization, and manually validate all scanner alerts.
