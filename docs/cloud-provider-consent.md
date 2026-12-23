# HUNT AI cloud provider setup and consent

Cloud inference is opt-in and disabled by default. Local Ollama remains the
default path whenever cloud consent is not enabled.

## Configure a provider

Choose one provider and enter its exact model ID:

```bash
bash ai/hunt-ai.sh provider-cloud-profile-set groq
```

Other supported IDs are `gemini` and `openrouter`. Selecting or changing a
profile does not enable cloud inference and automatically resets previous
consent.

Store the provider key using hidden terminal input and the separate
age-encrypted cloud vault:

```bash
bash ai/hunt-ai.sh provider-cloud-key-set groq
bash ai/hunt-ai.sh provider-cloud-vault-status
```

Never put an API key in a command argument, environment variable, issue,
commit, screenshot or chat message.

## Explicit cloud consent

Review the disclosure and type the exact confirmation:

```bash
bash ai/hunt-ai.sh provider-cloud-consent enable
```

The consent record is versioned and bound to the selected provider and model.
Changing the selection invalidates consent. Enabling consent does not itself
send a request: every request still displays a minimized evidence preview and
requires the exact word `SEND`.

HUNT locally limits usage to 10 requests per UTC month, 2048 output tokens per
request, a 20-second transport timeout and no automatic retries. This local
quota is not a provider billing cap and can be reset if the private ledger is
deleted. No monetary spending ceiling is configured. Provider charges may
apply; review current provider pricing and account spending controls before
enabling cloud use.

## Revoke consent

```bash
bash ai/hunt-ai.sh provider-cloud-consent disable
```

When cloud consent is disabled, HUNT uses the configured local provider. A
cloud failure never silently falls back to another provider or to a local
endpoint. Profile and consent status can be inspected with:

```bash
bash ai/hunt-ai.sh provider-cloud-profile-list
bash ai/hunt-ai.sh provider-cloud-vault-status
```

## Data-transfer boundary

Only the allowlisted, minimized aggregate evidence shown in the per-request
preview may be sent. Credentials are used only in provider authentication
headers. Cookies, tokens, encrypted session contents, raw URLs, query values,
local filesystem paths and arbitrary controller/workspace context are not
sent. Provider retention and processing remain subject to the selected
provider's policies.

Cloud responses are untrusted advisory data. HUNT's deterministic controller
continues to enforce scope, authorization, approval, STOP and execution gates.
No cloud response can execute a shell command or launch a scanner by itself.

## Development and testing

All cloud-pipeline tests use mocked credentials and transport. They do not
contact real providers or targets. Live cloud inference remains disabled until
the complete integration, review and Termux verification release gates pass.
