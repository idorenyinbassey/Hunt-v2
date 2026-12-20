# HUNT AI cloud-transfer security policy primitives

**Status: experimental cloud controller gate and read-only Provider Manager V1 catalog implemented; cloud provider setup remains disabled.**

This module establishes reusable fail-closed checks for a future cloud
provider manager. It does not enable cloud inference, send network requests,
store provider credentials, or grant written authorization to assess a target.

## Required controller behaviour

Before any remote inference request, the controller must:

1. Require an explicit cloud mode, explicit opt-in, a recognized consent
   version, and an explicitly selected provider and model.
2. Show the operator which provider/model will receive data and what
   categories of evidence will leave the device.
3. Build a minimized evidence object; do not serialize an entire workspace.
4. Pass that object through `sanitize_cloud_evidence` and stop if
   sanitization or size validation fails.
5. Keep API keys, cookies, tokens, passwords, credentials, and encrypted
   session payloads local. Never include them in prompts, logs, or reports.
6. Never silently switch providers or move from a free model to a paid model.
7. Keep scope, written-authorization verification, action validation,
   explicit approval, fixed argument construction, STOP, and audit controls
   local and independent of model output.

## Implemented in this change

- `require_cloud_opt_in(config)` rejects local/legacy configurations,
  missing consent, stale consent versions, and missing provider/model
  selections.
- `sanitize_cloud_evidence(evidence)` removes secret-bearing object fields,
  redacts common bearer/basic credentials and inline secret assignments,
  rejects unsupported values and excessive nesting, and caps serialized
  evidence at 64 KiB.
- Offline regression tests cover fail-closed consent, secret removal,
  string redaction, invalid input, nesting, and size limits.

## Important limitations

Redaction is defence in depth, not proof that arbitrary text is safe to
share. Provider integrations must use narrow, purpose-built evidence
allowlists and show a preview before transmission. New secret formats and
provider-specific metadata may require additional rules.

The `provider-manager-v1` command displays the built-in provider catalog and a safe summary of the current configuration. It performs no network checks and never displays API keys. Provider Manager V2 isolates API keys in `private/ai/provider.secret`, with mode-0600 file permissions and mode-0700 directory permissions; hidden terminal input is used and keys are never accepted in argv. This is permission-restricted storage, not encryption at rest. Cloud providers remain catalog-only; cloud setup, encrypted credential vaulting, quota handling, and provider-specific testing remain future work.
