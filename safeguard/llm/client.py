"""Sovereign LLM client — OpenAI-compatible, env-driven, offline-safe.

Talks to the ESDS sovereign Qwen endpoint (``SAFEGUARD_LLM_*``). Uses only the
standard library (``urllib``) so there is no foreign SDK dependency in the
default build. Per-node inference profiles carry reasoning on/off and
temperature (planner reasons; extraction nodes are cheap and deterministic).

The client never runs tools and never sees secrets from config files — the API
key is read from the environment at call time.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional

from safeguard.config.models import Settings


class LLMError(RuntimeError):
    pass


@dataclass(frozen=True)
class NodeProfile:
    reasoning: bool = False
    temperature: float = 0.0
    max_tokens: int = 1024


# Sensible defaults mirroring settings.example.yaml per_node_profiles.
PROFILES = {
    # The planner emits a small structured JSON decision; chain-of-thought is
    # unnecessary and, on reasoning models, risks a null `content`. Keep it off
    # for reliable, cheap, deterministic decisions.
    "planner": NodeProfile(reasoning=False, temperature=0.0, max_tokens=512),
    "extract": NodeProfile(reasoning=False, temperature=0.0, max_tokens=1024),
    "reporter": NodeProfile(reasoning=True, temperature=0.3, max_tokens=2048),
}


class LLMClient:
    def __init__(
        self,
        *,
        model: str,
        base_url: Optional[str],
        api_key_env: str = "SAFEGUARD_LLM_API_KEY",
        timeout: float = 60.0,
    ) -> None:
        self.model = model
        self.base_url = (base_url or "").rstrip("/")
        self.api_key_env = api_key_env
        self.timeout = timeout

    @classmethod
    def from_settings(cls, settings: Settings) -> "LLMClient":
        return cls(model=settings.llm_model, base_url=settings.llm_base_url,
                   api_key_env=settings.llm_api_key_env)

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def chat(
        self,
        messages: list[dict],
        *,
        node: str = "planner",
        profile: Optional[NodeProfile] = None,
        response_json: bool = False,
    ) -> str:
        if not self.configured:
            raise LLMError(
                "LLM base_url not configured (set SAFEGUARD_LLM_BASE_URL); "
                "use RulePlanner for offline/dev runs"
            )
        prof = profile or PROFILES.get(node, PROFILES["extract"])
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": prof.temperature,
            "max_tokens": prof.max_tokens,
        }
        # Qwen/vLLM hybrid-thinking toggle. The correct knob is
        # chat_template_kwargs.enable_thinking (NOT extra_body, which vLLM
        # ignores). A reasoning model with thinking on emits a separate
        # `reasoning` field and can leave `content` null if the token budget is
        # spent thinking — so structured nodes disable it (see PROFILES).
        payload["chat_template_kwargs"] = {"enable_thinking": prof.reasoning}
        if response_json:
            payload["response_format"] = {"type": "json_object"}

        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {os.environ.get(self.api_key_env, '')}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc
        try:
            message = body["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"unexpected LLM response shape: {exc}") from exc
        content = message.get("content")
        if not content:
            # A reasoning model can return content=null (all tokens spent in the
            # `reasoning` field). Fail cleanly so the caller falls back to the
            # deterministic planner rather than crashing on a None.
            raise LLMError("LLM returned empty content "
                           f"(finish_reason={body['choices'][0].get('finish_reason')})")
        return content.strip()
