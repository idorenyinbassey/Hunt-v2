# HUNT AI guarded cloud-request pipeline

## Status

Design contract only. This document does not enable cloud inference. The live
controller must remain fail-closed until the implementation and offline
integration tests satisfy every invariant below.

## Trust boundaries

- HUNT's deterministic controller owns scope, authorization, consent, approval,
  STOP handling, request limits and execution.
- The provider model is an untrusted advisory processor. It cannot select a
  provider, alter scope, grant authorization, approve an action, invoke a
  scanner, or run a shell command.
- Cloud providers receive only the minimized, sanitized evidence approved in
  the per-request preview. They never receive local session contents,
  credentials, raw URLs, query values, local filesystem paths or arbitrary
  controller/workspace objects.
- Provider API keys are authentication material, not evidence. They must be
  retrieved only from the encrypted provider vault and held only for one
  confirmed request.

## Required state sequence

`DISABLED -> CONSENT_VALIDATED -> EVIDENCE_BUILT -> PREVIEWED -> SEND_CONFIRMED
-> BUDGET_RESERVED -> CREDENTIAL_LEASED -> REQUEST_BUILT -> TRANSPORTED
-> RESPONSE_VALIDATED -> CLEANED`

Any failed check transitions to `CANCELLED` or `FAILED_CLOSED`. There is no
fallback transition to a different provider, local endpoint, broader evidence
set, larger budget, or scanner execution.

### Ordering invariants

1. Validate the selected provider against the fixed provider catalog and saved
   profile. Provider ID, model, endpoint and adapter must match exactly.
2. Require cloud mode, current versioned consent and explicit cloud opt-in.
3. Build evidence from a fixed allowlist. Never serialize the full controller
   context or arbitrary workspace objects.
4. Canonically serialize the minimized evidence once. Display that exact
   payload, a digest, provider/model identity, authentication-header disclosure,
   and provider retention/training disclosure.
5. Accept only the exact input `SEND`. Cancellation must happen before vault
   unlock, request construction, opener creation or network setup.
6. Reserve the durable request, output-token and estimated-spend budget. If a
   spending ceiling is active, missing or untrusted price estimates fail closed.
7. Open the ephemeral credential lease only after confirmation and budget
   reservation. The lease must match the fixed profile's adapter.
8. Build the request through the selected fixed adapter. The exact confirmed
   evidence serialization must be used without re-serialization or mutation.
9. Send through the bounded transport: approved provider HTTPS host, TLS,
   redirects refused, total deadline, response byte cap, no implicit retries.
10. Parse the response with the selected adapter, then validate the strict HUNT
    advisory schema against deterministic controller allowlists.
11. Close response, request, header and credential references in a `finally`
    path. No key, prompt, evidence or response content is written to the budget
    ledger or audit log.
12. Return only the sanitized advisory summary and permitted action proposals.
    Existing controller approval, scope/session rechecks, STOP and execution
    gates remain mandatory.

## Provider-specific authentication

- OpenAI-compatible GroqCloud and OpenRouter requests use the provider's
  documented bearer-auth header.
- Gemini's native adapter translates the ephemeral bearer-shaped lease input
  into the Gemini `x-goog-api-key` header. The key must not appear in URL query
  parameters or the request body.
- Local Ollama remains local and must not be silently selected as a cloud
  fallback.

## Failure behavior

| Failure point | Required behavior |
|---|---|
| Consent/profile/model/adapter mismatch | Stop before evidence transfer or vault access |
| Evidence sanitization/size failure | Stop; show no partial payload |
| SEND cancelled or not exact | Stop before budget reservation, vault unlock and transport |
| Budget unavailable/exhausted | Stop before vault unlock and transport |
| Vault locked/missing/invalid | Stop; no transport |
| Request construction failure | Close lease; no retry unless separately budget-authorized |
| Redirect, disallowed host, timeout or oversized response | Abort; normalize error without URL/header/secret text |
| Malformed or out-of-schema model output | Reject proposal; no plan or execution |
| STOP or user cancellation | Abort remaining work and close resources |

## Offline integration test matrix

- Assert the exact sequence of events for GroqCloud, OpenRouter and Gemini.
- Assert SEND cancellation results in zero vault and transport calls.
- Assert budget exhaustion results in zero vault and transport calls.
- Assert profile, model and adapter mismatches fail before vault access.
- Assert vault failures result in zero transport calls.
- Assert the exact confirmed canonical evidence bytes reach the adapter.
- Assert credentials are absent from evidence, request body, logs, errors and
  persisted ledger rows.
- Assert redirects are refused for both default and injected openers.
- Assert total response deadline and response-byte cap under slow-drip and
  oversized-response simulations.
- Assert adapter parsing and strict response-schema validation reject
  malformed, extra-field, duplicate and unauthorized action proposals.
- Assert response/request/header references are dropped and the credential
  lease closes on success, parse failure, transport failure, timeout and STOP.
- Run the complete `tests/run.sh` suite. No test may contact a real provider or
  target.

## Release gate

Cloud inference remains disabled until all supporting PRs are integrated,
these invariants are implemented in the actual controller path, the complete
offline suite and GitHub Actions pass on the final commit, the security review
is clean, and Termux verification succeeds.
