# HUNT AI — approved execution preview

This optional component uses an OpenAI-compatible chat-completions provider
to propose structured actions. It is deliberately not a general-purpose
agent and does not expose a shell tool to the model.

## Current supported actions

- recon: dispatches modules/recon.sh <domain> <label> [--auth].
- xsstrike: dispatches modules/xsstrike.sh <label> [--auth], only when
  the existing gf_xss.txt candidate file is non-empty.
- dalfox: dispatches modules/dalfox.sh <label> [--auth] as a second XSS opinion,
  only when gf_xss.txt is non-empty and Dalfox is installed.
- sstimap: dispatches modules/sstimap.sh <label> [--auth] in detection-only
  mode against recon/urls.txt when SSTImap is installed. The wrapper does not
  enable interactive or OS-shell exploitation.

The controller validates target scope before planning and again before
execution. Authenticated actions require an explicit --auth planning
request and an existing saved session for the same label. Session contents
are never read by the AI controller.

## Provider configuration

Run bash ai/hunt-ai.sh configure. Remote provider URLs must use HTTPS;
HTTP is allowed only for localhost. API keys are stored in
private/ai/provider.key with mode 0600. Provider configuration, plans,
and audit records are private and gitignored.

## Workflow

1. Configure the provider.
2. Run bash ai/hunt-ai.sh plan <label> <in-scope-domain> [--auth].
3. Inspect the displayed plan.
4. Run bash ai/hunt-ai.sh execute <plan-id>.
5. Type APPROVE to approve the exact plan.

Plans are single-use. Each action is checked against the current scope,
session state, evidence availability and STOP switch. Existing HUNT modules
retain their own checks and active-operation prompts. A failed action stops
the remaining plan.

## Security boundary

The model may return only a JSON proposal with a module name, auth boolean,
and human-readable reason. The controller validates these against a fixed
allowlist and constructs argument arrays itself. No model-generated shell
text, command, URL, path, or flag is executed.

The provider receives the target hostname, workspace label, session-presence
boolean and selected reconnaissance file line counts. It does not receive
cookies, passwords, decrypted session data, or raw URL lists. Treat provider
prompts and target metadata as disclosed to the configured provider.

This is an early execution-first preview, not a substitute for operator
review, written authorization, or manual validation of findings.
