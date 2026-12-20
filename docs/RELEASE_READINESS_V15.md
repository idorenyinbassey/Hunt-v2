# HUNT AI V15 — Final Architecture and Release Readiness

## Purpose

V15 adds a deterministic, local-only static audit of the HUNT V1–V14 architecture.
It is a release checklist aid, not a security certification.

Run it from the repository root:

```bash
bash ai/hunt-ai.sh release-readiness-v15
```

The command writes JSON and Markdown reports to
`reports/hunt-ai-release-readiness-v15/`.

## What it checks

- Required V1–V14 engine, controller, shell entrypoint, test and documentation files.
- Presence of V1–V14 regression scripts and their registration in `tests/run.sh`.
- HUNT AI CLI, menu, regression-suite and documentation integration for V15.
- Static markers for the constrained controller, V12 non-executable preflight
  and V14 read-only workflow hub.

A missing required component, unsafe source file, absent integration route,
unregistered test or missing safety marker blocks the audit.

## Interpreting the result

- `blocked`: one or more static checks failed; review the listed failures.
- `static_checks_passed_operator_review_required`: all static checks passed,
  but human review and the remaining release gates are still required.

The marker checks are intentionally simple regression tripwires. They do not
prove that the referenced code is safe, reachable, or correct at runtime.

## Safety boundaries

V15 is read-only with respect to targets and assessment execution. It makes
no DNS/HTTP requests, invokes no Ollama provider, launches no scanner, creates
no execution plan, and grants no approval. Authorization remains
`not_assessed`; active testing is not permitted by this report.

HUNT retains its hybrid architecture: provider-backed intelligence may advise,
while deterministic local code enforces scope, STOP, session binding, fixed
module selection/arguments, and explicit operator approval. A local scope
allowlist is not proof of written authorization. Candidate leads and scanner
output still require analyst validation.

## Release gates not performed by this command

1. Review the source changes and threat-model implications.
2. Run `bash tests/run.sh` and inspect the complete pass/fail/skip summary.
3. Verify GitHub Actions succeeds for the exact reviewed branch commit.
4. Pull the merged commit and repeat compilation/regression tests on Termux.
5. Review documentation, known limitations, and operator-facing workflows.

Do not describe the toolkit as fully release-certified solely because this
static audit passes.
