"""Provider adapter boundary for HUNT AI.

The initial adapter deliberately supports the existing OpenAI-compatible
Chat Completions contract. Ollama remains compatible through its local
/v1 endpoint. Provider-specific adapters can be registered without changing
HUNT's deterministic policy or execution controller.
"""
import json
import urllib.request


class ProviderAdapterError(ValueError):
    """Raised when provider selection or response validation fails."""


class OpenAICompatibleAdapter:
    adapter_id = "openai_compatible"

    def build_request(self, base_url, body, headers):
        if not isinstance(base_url, str) or not base_url:
            raise ProviderAdapterError("provider base URL is missing")
        if not isinstance(body, bytes):
            raise ProviderAdapterError("provider request body must be bytes")
        if not isinstance(headers, dict):
            raise ProviderAdapterError("provider request headers are invalid")
        safe_headers = dict(headers)
        return urllib.request.Request(
            base_url.rstrip("/") + "/chat/completions",
            data=body,
            headers=safe_headers,
            method="POST",
        )

    def parse_response(self, response_body):
        try:
            result = json.loads(response_body.decode("utf-8"))
            content = result["choices"][0]["message"]["content"]
            proposal = json.loads(content)
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, IndexError,
                TypeError, AttributeError) as exc:
            raise ProviderAdapterError(
                "provider returned an invalid Chat Completions JSON response"
            ) from exc
        if not isinstance(proposal, dict):
            raise ProviderAdapterError("provider response must contain a JSON object")
        return proposal


_ADAPTERS = {
    OpenAICompatibleAdapter.adapter_id: OpenAICompatibleAdapter,
}


def adapter_for_config(config):
    """Resolve an explicitly named adapter; legacy configs default safely."""
    if not isinstance(config, dict):
        raise ProviderAdapterError("provider configuration must be an object")
    adapter_id = config.get("adapter", OpenAICompatibleAdapter.adapter_id)
    if not isinstance(adapter_id, str) or adapter_id not in _ADAPTERS:
        raise ProviderAdapterError("unsupported provider adapter; refusing provider request")
    return _ADAPTERS[adapter_id]()
