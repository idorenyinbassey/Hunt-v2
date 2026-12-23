"""Provider adapter boundary for HUNT AI.

The initial adapter deliberately supports the existing OpenAI-compatible
Chat Completions contract. Ollama remains compatible through its local
/v1 endpoint. Provider-specific adapters can be registered without changing
HUNT's deterministic policy or execution controller.
"""
import json
import urllib.request
from urllib.parse import urlparse


class ProviderAdapterError(ValueError):
    """Raised when provider selection or response validation fails."""


class OpenAICompatibleAdapter:
    adapter_id = "openai_compatible"
    MAX_REQUEST_BYTES = 256 * 1024

    def build_request(self, base_url, body, headers):
        if not isinstance(base_url, str) or not base_url:
            raise ProviderAdapterError("provider base URL is missing")
        if not isinstance(body, bytes) or len(body) > self.MAX_REQUEST_BYTES:
            raise ProviderAdapterError("provider request body is invalid or exceeds the adapter size limit")
        if not isinstance(headers, dict):
            raise ProviderAdapterError("provider request headers are invalid")

        endpoint = base_url.rstrip("/")
        try:
            parsed = urlparse(endpoint)
            parsed_host = parsed.hostname
        except ValueError as exc:
            raise ProviderAdapterError("provider endpoint URL is malformed") from exc
        if parsed_host == "openrouter.ai":
            try:
                port = parsed.port
            except ValueError as exc:
                raise ProviderAdapterError("OpenRouter endpoint is malformed") from exc
            if (parsed.scheme != "https" or port not in (None, 443)
                    or parsed.username or parsed.password or parsed.query
                    or parsed.fragment or parsed.path != "/api/v1"):
                raise ProviderAdapterError("OpenRouter endpoint must use its fixed HTTPS API origin")
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProviderAdapterError("OpenRouter request body must be valid JSON") from exc
            if not isinstance(payload, dict):
                raise ProviderAdapterError("OpenRouter request body must be a JSON object")
            provider = payload.get("provider", {})
            if not isinstance(provider, dict):
                raise ProviderAdapterError("OpenRouter provider options must be an object")
            provider = dict(provider)
            provider["allow_fallbacks"] = False
            payload["provider"] = provider
            # OpenRouter's legacy model fallback list is not permitted.
            payload.pop("models", None)
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        safe_headers = dict(headers)
        return urllib.request.Request(
            endpoint + "/chat/completions",
            data=body,
            headers=safe_headers,
            method="POST",
        )

    def parse_response(self, response_body):
        try:
            if not isinstance(response_body, bytes) or len(response_body) > 1024 * 1024:
                raise ProviderAdapterError("provider response is invalid or exceeds the 1 MiB limit")
            result = json.loads(response_body.decode("utf-8"))
            content = result["choices"][0]["message"]["content"]
            proposal = json.loads(content)
        except ProviderAdapterError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, IndexError,
                TypeError, AttributeError) as exc:
            raise ProviderAdapterError(
                "provider returned an invalid Chat Completions JSON response"
            ) from exc
        if not isinstance(proposal, dict):
            raise ProviderAdapterError("provider response must contain a JSON object")
        return proposal


class GeminiDeveloperAdapter:
    """Native Gemini Developer API adapter; never uses OpenAI/Bearer auth."""

    adapter_id = "google_gemini"

    def build_request(self, base_url, body, headers):
        import re
        from urllib.parse import quote, urlparse

        if not isinstance(base_url, str) or not isinstance(body, bytes) or len(body) > 256 * 1024 or not isinstance(headers, dict):
            raise ProviderAdapterError("Gemini request inputs are invalid or exceed the adapter size limit")
        try:
            parsed = urlparse(base_url.rstrip("/"))
            parsed_port = parsed.port
            parsed_host = parsed.hostname
        except ValueError as exc:
            raise ProviderAdapterError("Gemini endpoint URL is malformed") from exc
        if (parsed.scheme != "https" or parsed_host != "generativelanguage.googleapis.com"
                or parsed_port not in (None, 443) or parsed.username or parsed.password
                or parsed.query or parsed.fragment or parsed.path.rstrip("/") not in {"/v1beta", "/v1"}):
            raise ProviderAdapterError("Gemini endpoint must be the official HTTPS Developer API host")
        try:
            source = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderAdapterError("provider request body is invalid JSON") from exc
        if not isinstance(source, dict):
            raise ProviderAdapterError("provider request body must be a JSON object")
        model = source.get("model")
        if not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", model):
            raise ProviderAdapterError("Gemini model identifier is invalid")
        messages = source.get("messages")
        if not isinstance(messages, list) or not messages or len(messages) > 16:
            raise ProviderAdapterError("Gemini message list is invalid")
        system_parts = []
        contents = []
        total_chars = 0
        for message in messages:
            if not isinstance(message, dict) or not isinstance(message.get("content"), str):
                raise ProviderAdapterError("Gemini supports bounded text-only messages in this adapter")
            total_chars += len(message["content"])
            if len(message["content"]) > 65536 or total_chars > 131072:
                raise ProviderAdapterError("Gemini text input exceeds the adapter size limit")
            role = message.get("role")
            if role == "system":
                system_parts.append(message["content"])
            elif role in {"user", "assistant"}:
                contents.append({
                    "role": "user" if role == "user" else "model",
                    "parts": [{"text": message["content"]}],
                })
            else:
                raise ProviderAdapterError("unsupported Gemini message role")
        if not contents:
            raise ProviderAdapterError("Gemini request requires at least one user/model message")
        payload = {
            "contents": contents,
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
                "maxOutputTokens": 2048,
            },
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\\n\\n".join(system_parts)}]}
        key = headers.get("Authorization", "")
        if (not isinstance(key, str) or not key.startswith("Bearer ") or len(key) <= 7
                or len(key) > 4103 or any(ord(char) < 0x20 or ord(char) == 0x7f for char in key[7:])):
            raise ProviderAdapterError("Gemini API key is missing or malformed")
        safe_headers = {"Content-Type": "application/json", "x-goog-api-key": key[7:]}
        url = parsed.scheme + "://" + parsed.netloc + parsed.path.rstrip("/")
        url += "/models/" + quote(model, safe="") + ":generateContent"
        return urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                      headers=safe_headers, method="POST")

    def parse_response(self, response_body):
        try:
            if not isinstance(response_body, bytes) or len(response_body) > 1024 * 1024:
                raise ProviderAdapterError("Gemini response is invalid or exceeds the 1 MiB limit")
            result = json.loads(response_body.decode("utf-8"))
            candidates = result["candidates"]
            parts = candidates[0]["content"]["parts"]
            content = "".join(part["text"] for part in parts if isinstance(part, dict) and isinstance(part.get("text"), str))
            proposal = json.loads(content)
        except ProviderAdapterError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, IndexError,
                TypeError, AttributeError) as exc:
            raise ProviderAdapterError("Gemini returned no valid JSON candidate") from exc
        if not isinstance(proposal, dict):
            raise ProviderAdapterError("Gemini response must contain a JSON object")
        return proposal


_ADAPTERS = {
    OpenAICompatibleAdapter.adapter_id: OpenAICompatibleAdapter,
    GeminiDeveloperAdapter.adapter_id: GeminiDeveloperAdapter,
}


def adapter_for_config(config):
    """Resolve an explicitly named adapter; legacy configs default safely."""
    if not isinstance(config, dict):
        raise ProviderAdapterError("provider configuration must be an object")
    adapter_id = config.get("adapter", OpenAICompatibleAdapter.adapter_id)
    if not isinstance(adapter_id, str) or adapter_id not in _ADAPTERS:
        raise ProviderAdapterError("unsupported provider adapter; refusing provider request")
    return _ADAPTERS[adapter_id]()
