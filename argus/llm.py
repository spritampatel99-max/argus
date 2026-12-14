#!/usr/bin/env python3
"""
LLM client: pluggable reasoning brain for Argus.

Works with any OpenAI-compatible chat completions endpoint (Ollama, LM Studio,
vLLM, llama.cpp server, OpenRouter, Groq, DeepSeek, OpenAI...). Configure with:

    ARGUS_LLM_BASE_URL   e.g. http://localhost:11434/v1
    ARGUS_LLM_MODEL      e.g. qwen2.5:14b
    ARGUS_LLM_API_KEY    optional bearer token

No endpoint configured -> available() is False and the agent runs on its
deterministic skills only.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional


class LLMClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: int = 60,
    ):
        self.base_url = (base_url or os.environ.get("ARGUS_LLM_BASE_URL") or "").rstrip("/")
        self.model = model or os.environ.get("ARGUS_LLM_MODEL") or ""
        self.api_key = api_key or os.environ.get("ARGUS_LLM_API_KEY") or ""
        self.timeout = timeout

    def available(self) -> bool:
        return bool(self.base_url and self.model)

    def chat(self, messages: List[Dict[str, str]], temperature: float = 0.2) -> str:
        if not self.available():
            raise RuntimeError("LLM not configured (set ARGUS_LLM_BASE_URL and ARGUS_LLM_MODEL)")
        import requests

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            from urllib.parse import urlparse
            parsed = urlparse(self.base_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
                raise RuntimeError("refusing to send LLM API key over cleartext http:// to a non-loopback host; use https://")
            headers["Authorization"] = f"Bearer {self.api_key}"
        resp = requests.post(
            f"{self.base_url}/chat/completions",
            headers=headers,
            json={"model": self.model, "messages": messages, "temperature": temperature},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError(f"unexpected LLM response shape: {str(data)[:300]}") from exc
        if not isinstance(content, str):
            raise RuntimeError(f"unexpected LLM response shape (non-string content): {str(data)[:300]}")
        return content

    def chat_json(self, messages: List[Dict[str, str]], temperature: float = 0.1) -> Dict[str, Any]:
        """Chat and parse the first JSON object in the reply."""
        raw = self.chat(messages, temperature=temperature)
        start = raw.find("{")
        end = raw.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError(f"no JSON object in LLM reply: {raw[:300]}")
        return json.loads(raw[start : end + 1])
