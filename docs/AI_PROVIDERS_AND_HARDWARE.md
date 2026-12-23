# HUNT AI hardware, deployment modes and provider policy

**Project status: experimental.** HUNT Toolkit V2 and its AI-assisted workflows are experimental software. A passing test suite, a successful local run, or a clean V15 static audit is not a security certification, production-readiness guarantee, or authorization to test a target.

This document describes deployment guidance and the intended provider architecture. Provider names below are candidates for staged integration; listing a provider does not mean that HUNT currently ships, tests, or supports its adapter.

## 1. Deployment modes

The intended provider-neutral design has three operator-selected modes:

- **Local:** inference runs on the operator's device or a machine the operator controls. Ollama is the current documented local-provider path.
- **Cloud:** inference uses an explicitly configured remote provider over HTTPS. This mode must remain opt-in and must disclose the provider, model, data categories sent, and expected cost/quota implications before data is transmitted.
- **Hybrid:** the operator chooses which tasks may use local or cloud inference through explicit policy. HUNT must never silently switch providers or move data to a paid model.

The same deterministic HUNT controls apply in every mode. Scope validation, written-authorization responsibility, STOP handling, session binding, fixed argument construction, module allowlists, rate limits, audit records, and explicit operator approval remain local HUNT responsibilities. An LLM is advisory and untrusted; it cannot grant authorization, approve an action, override STOP, select arbitrary commands, or weaken a deterministic check.

**Current implementation status:** HUNT supports local Ollama configuration and guided setup for Gemini, Groq and OpenRouter cloud profiles. Cloud credentials use a separate age-encrypted vault. Versioned provider/model-bound consent, minimized evidence preview, exact per-request SEND confirmation, bounded provider transport, a persistent local request budget and provider-specific adapters are implemented and covered by offline tests. The current local budget is 10 requests per UTC month and 2048 output tokens per request; it is not a monetary spending ceiling. No live provider request or account billing/quota validation is performed by the offline suite. Hybrid per-task routing is still a planned capability; HUNT does not silently switch providers.

## 2. Hardware guidance

HUNT's core deterministic workflows should not be restricted to the hardware of one phone. The operator can run the toolkit on a supported Termux/Android or Linux environment and use a separate inference host or an approved cloud provider where local inference is impractical.

The following are **planning estimates, not validated HUNT minimum requirements**. Actual needs depend heavily on model architecture, quantization, context length, runtime, concurrency, operating system overhead, and workload. They must be measured on each supported platform before being advertised as tested requirements.

| Deployment profile | Indicative resources | Suitable use |
|---|---|---|
| Core HUNT without local LLM | 2 CPU cores, 2–4 GB RAM, 2 GB free storage for the application plus additional space for tools/evidence | Deterministic workspace, evidence, reporting and safety workflows; tool installation may require substantially more storage |
| Lightweight local inference | 4+ CPU cores, 8 GB RAM, 5–10 GB free model storage | Small quantized models, short prompts, low concurrency; performance may be slow |
| Recommended local inference | 6–8+ CPU cores, 16 GB RAM, 10–25 GB free model storage | More capable quantized models and longer context windows |
| AI-intensive local inference | 8+ CPU cores, 32 GB+ RAM, suitable GPU with sufficient VRAM, fast SSD/NVMe and 25 GB+ model storage | Larger models, longer context, multiple concurrent tasks; exact GPU/VRAM needs are model-specific |

Additional considerations:

- **CPU:** more cores and newer instruction sets can improve CPU inference, but do not guarantee acceptable latency.
- **RAM:** model weights, context/KV cache, runtime, and the Android/Linux environment all consume memory. Swap is not a substitute for adequate RAM and may make inference very slow.
- **GPU:** GPU acceleration is optional for core HUNT. Compatibility depends on the runtime, drivers, device, and model format. Mobile GPU/NPU acceleration is not assumed.
- **Storage:** reserve space for HUNT dependencies, wordlists, recon evidence, reports, model files, and temporary files. Model downloads can be several gigabytes or more.
- **Network:** core local workflows should remain usable offline where their dependencies are installed. Cloud inference requires connectivity and may incur latency, quota limits, or charges.

HUNT should report its tested platform/runtime combinations separately from theoretical compatibility. Android/Termux, Debian proot, and desktop Linux must not be described as interchangeable without platform-specific tests.

## 3. Cloud provider candidates

The following shortlist includes recurring free tiers, usage-limited free access, and introductory credits. Availability, model lists, eligibility, quotas, pricing, and terms change. Check the provider's current official documentation and account dashboard before use.

| Provider | Intended classification | Notes and official information |
|---|---|---|
| Google Gemini API / AI Studio | Free tier for eligible accounts and models; paid usage may also be available | Free-tier eligibility, model access, rate limits and data terms vary. [Gemini API documentation](https://ai.google.dev/gemini-api/docs) |
| GroqCloud | Free developer tier with model-specific limits; paid options available | RPM, RPD, TPM and TPD limits vary by model/account. [Rate limits](https://console.groq.com/docs/rate-limits) |
| OpenRouter | Free model variants plus paid models | Free models are rate-limited and can change; check the free model listing and current account limits. [Free models](https://openrouter.ai/collections/free-models) · [FAQ](https://openrouter.ai/docs/faq) |
| Cloudflare Workers AI | Free daily allocation on eligible plans; paid usage/overages | Allocation is measured in Neurons and model availability can vary. [Workers AI](https://developers.cloudflare.com/workers-ai/) |
| Cerebras Inference | Introductory/trial credits, not assumed to be a permanent free tier | Treat promotional credits as temporary and verify current eligibility and expiry. [Cerebras Inference docs](https://inference-docs.cerebras.ai/) |

A free tier is not unlimited service. Do not hard-code quota promises or imply that a free account will always be available. Distinguish recurring free allowances from temporary trial credits and paid plans. HUNT must never silently fall back from a free model/provider to paid usage.

Potential paid providers may be added separately where useful, but the architecture must not require a paid AI subscription for fundamental HUNT safety, scope, evidence, reporting, or deterministic assessment workflows.

## 4. Cloud privacy and cost requirements

Before cloud inference is enabled as a supported HUNT feature, the implementation must provide:

1. **Explicit opt-in and disclosure.** Show the selected provider/model and the exact categories of data that will leave the device. Do not infer consent from provider configuration alone.
2. **Data minimization.** Prefer aggregate counts and narrowly selected, sanitized evidence snippets. Do not upload entire workspaces or recon files by default.
3. **Secret redaction and hard exclusions.** API keys, passwords, cookies, authorization headers, tokens, private keys, and decrypted or encrypted session payloads must never be sent. Redaction must be deterministic and tested before any network request.
4. **Local control plane.** Scope, authorization checks, STOP, module allowlists, fixed argv, session binding, approval, rate limits, and audit decisions remain local and cannot be delegated to a provider.
5. **No silent provider switching.** The operator chooses fallback behavior. A free-tier error must not trigger a paid provider/model without fresh explicit consent.
6. **Quota and spend controls.** Expose known limits where available, handle rate limits with bounded retry/backoff, avoid infinite retries, and allow the operator to disable paid usage or set a spending ceiling where the provider supports it.
7. **Credential protection.** Store provider keys with restrictive local permissions; never place them in command-line arguments, logs, reports, test fixtures, or chat output.
8. **Failure isolation.** Provider outage, quota exhaustion, or loss of connectivity must not disable deterministic local workflows or weaken safety checks.
9. **Provider terms awareness.** Document the provider's current retention, training-use, region, and data-processing terms where verified. Do not promise privacy properties that the provider has not documented.
10. **Untrusted output handling.** Treat all model output as untrusted suggestions. Validate it locally against strict schemas and deterministic policy.

The guarded cloud request path enforces explicit consent, provider/model binding, minimized evidence preview, per-request SEND confirmation, secret/session exclusion, bounded transport and a local request budget. The local request budget is not a provider billing cap. Review the selected provider's current pricing, retention and data-processing terms before enabling cloud inference.

## 5. Provider Manager V1 and integration/test gates

Run the read-only provider inventory:

    bash ai/hunt-ai.sh provider-manager-v1

V1 lists the built-in provider catalog and summarizes the currently configured
provider without displaying API keys. It validates local configuration file
permissions and endpoint/mode consistency. It performs no network checks,
changes no settings, and does not test whether an endpoint or model is online.
The existing local OpenAI-compatible endpoint (with Ollama as the documented example) remains the only supported configured path. Gemini, Groq, OpenRouter,
Cloudflare Workers AI, and Cerebras are catalog-only entries; they cannot be
selected or configured in V1. Cloud inference remains unavailable through the
provider manager until secure credential storage and provider-specific setup
are implemented and tested.

Cloud support should be delivered incrementally, not as one large provider switch. The intended sequence is:

1. Document hardware, experimental status, deployment modes and privacy policy.
2. Introduce a provider-neutral adapter/registry and read-only provider catalog while retaining the current Ollama path (implemented in stages).
3. Add secure multi-provider configuration and credential storage with cloud disabled by default.
4. Add one provider adapter at a time, beginning with providers whose API and model capabilities can be tested reliably.
5. Add capability checks, provider health checks, model evaluation, quota/error handling and operator-visible usage information.
6. Verify cloud consent, redaction, secret exclusion, no silent paid fallback, offline behavior, and unchanged deterministic execution controls.

Each integration must test at least: invalid/missing credentials; malformed provider responses; timeout and network failure; rate-limit responses; provider/model switching; no-provider mode; cloud-disabled-by-default behavior; redaction of secrets; rejection of session material; no network request during local-only/read-only workflows; and unchanged scope, STOP, authorization, approval, fixed-argument and audit gates.

Provider compatibility is not guaranteed merely because an endpoint accepts an OpenAI-style request. Model context limits, structured-output support, tool/function calling, response formats, rate limits and policy terms differ.

## 6. Experimental-use notice

HUNT V2 is an experimental security-assessment toolkit. Use it only on systems you own or where you have explicit written authorization and comply with the applicable rules. A local scope allowlist is not proof of authorization. A saved session is not proof of permission. A model recommendation, candidate match, static audit, or successful test run is not proof that a target is vulnerable or secure.

Operators must review all AI-generated suggestions and scanner output. Never use an LLM as the authority for whether testing is permitted. Keep sensitive evidence local unless a future, explicitly enabled and reviewed cloud workflow clearly explains what will be disclosed.

---
*Provider and hardware information is subject to change. Recheck linked official documentation before configuring a provider or relying on a quota.*
