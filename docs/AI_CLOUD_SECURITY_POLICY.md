# HUNT AI cloud-transfer security policy primitives

**Status: experimental cloud transfer gate, local and cloud age-encrypted credential vaults, and fixed Groq/OpenRouter profile setup implemented; cloud inference remains disabled.**

This policy module establishes reusable fail-closed checks for cloud requests.
The profile manager can store fixed-endpoint metadata and encrypted cloud
credentials, but no cloud inference request is enabled by the current CLI.
Nothing here grants written authorization to assess a target.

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

The `provider-manager-v1` command displays the built-in provider catalog and a safe summary of the active local configuration. It performs no network checks and never displays API keys. Provider Manager V2 introduced a permission-restricted legacy `private/ai/provider.secret` file; this format is not encrypted at rest and is retained only for explicit migration compatibility. New local credentials use the age-encrypted local vault. Groq and OpenRouter profile metadata and keys can now be configured in separate cloud-only stores, but cloud inference, quota handling, and provider-specific request integration remain future work.


## Provider Manager V3 — encrypted local credential vault

The local credential vault uses the existing `age` passphrase-encryption
backend and stores ciphertext at `private/ai/provider-vault.age`. HUNT does
not implement custom cryptography. The passphrase is collected by the age
process from its controlling terminal; it is not supplied through command
arguments or environment variables.

Vault operations enforce private directory/file permissions, regular-file
checks, symlink rejection, an OS file lock, bounded input, authenticated
decryption, and atomic replacement. The controller decrypts only when a
provider request needs the selected local profile's key. There is no
persistent plaintext cache or indefinite unlocked state. The explicit
unlock command is a one-command passphrase/ciphertext verification; lock is
the default state between commands.

The V3 local vault does not enable cloud inference. It remains dedicated to
the configured loopback provider. Cloud profiles and credentials use a
separate metadata registry and a separate encrypted vault. Provider inventory
never decrypts either vault. A legacy V2 plaintext key can be migrated only through an explicit
`MIGRATE` confirmation; encryption must succeed before the old file is
removed. File deletion is not guaranteed secure erasure on flash storage.

Security limits:
- Python cannot guarantee erasure of every immutable in-memory string copy.
  HUNT limits the lifetime of decrypted values and avoids persistent caches,
  but this is not a hardware-backed enclave.
- A copied ciphertext permits offline passphrase guessing. Use a strong,
  unique passphrase and protect device backups.
- There is no meaningful offline lockout: an attacker can copy the ciphertext
  and bypass any on-device retry counter. Strong passphrase entropy is the
  primary defence against offline guessing.
- Malware or an attacker controlling the device/process/terminal while the
  vault is in use may still capture the decrypted credential.
- Missing age, unsafe paths, invalid permissions, incorrect passphrases,
  malformed vault data, or authentication failures block access. There is no
  plaintext fallback.
- Device-level encryption and a strong Android device lock remain important.

The existing cloud transfer gate, explicit consent and SEND confirmation,
minimized evidence allowlist, provider/model selection, HTTPS requirements,
no-paid-fallback policy, and local deterministic scope/STOP/approval
boundaries remain separate and unchanged. Cloud inference remains disabled until active-profile selection, provider
request integration, quota handling, privacy review, and independent security
testing are complete.

## Cloud Provider Profiles V1 — configuration-only stage

The profile registry supports two fixed HTTPS providers:

- GroqCloud: `https://api.groq.com/openai/v1`
- OpenRouter: `https://openrouter.ai/api/v1`

Profile metadata is stored in `private/ai/provider-profiles.json`, with exact
provider model IDs and no credentials. Endpoints are compiled into the
allowlist; arbitrary remote URLs are not accepted. Profile setup requires an
explicit `CONFIGURE` confirmation and performs no network request.

Cloud API keys are entered through hidden terminal input and stored in a
separate age-encrypted file, `private/ai/provider-cloud-vault.age`. This is
deliberately separate from the local Ollama vault,
`private/ai/provider-vault.age`. Cloud credential commands cannot overwrite
or clear the local credential. Both vaults use the same passphrase-based
age backend and retain no persistent plaintext cache.

Commands:

    bash ai/hunt-ai.sh provider-cloud-profile-set groq
    bash ai/hunt-ai.sh provider-cloud-profile-set openrouter
    bash ai/hunt-ai.sh provider-cloud-profile-list
    bash ai/hunt-ai.sh provider-cloud-key-set <groq|openrouter>
    bash ai/hunt-ai.sh provider-cloud-key-clear <groq|openrouter>
    bash ai/hunt-ai.sh provider-cloud-vault-status

These commands only manage profile metadata and encrypted credentials.
They do not validate credentials, call provider endpoints, activate a cloud
profile, grant consent, or enable inference. Provider free tiers, model
availability, quotas, retention, and billing can change and must be checked
against current provider terms. OpenRouter's API defaults to provider-level
failover; the integration must explicitly set `provider.allow_fallbacks=false`
and must not send a model fallback list. Otherwise the router could move the
same model request to another hosting provider with different pricing or data
handling. The next integration stage must preserve the versioned consent gate,
exact evidence preview, per-request `SEND` approval, and prohibit silent
model/provider or free-to-paid fallback.
