from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from typing import Dict, List

import httpx
from pydantic import BaseModel


class ChatMessage(BaseModel):
    role: str
    content: str


class BaseLLMClient(ABC):
    @abstractmethod
    async def generate(self, messages: List[ChatMessage], temperature: float = 0.2) -> str:
        raise NotImplementedError


class OpenAICompatibleClient(BaseLLMClient):
    """Async OpenAI-compatible chat client for live red-team & arena battles."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        model: str = "gpt-4o-mini",
        timeout_seconds: float = 45.0,
    ) -> None:
        if not api_key:
            raise ValueError("AGENT_ARENA_API_KEY is required when provider=openai")
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds

    async def generate(self, messages: List[ChatMessage], temperature: float = 0.2) -> str:
        body: Dict[str, object] = {
            "model": self.model,
            "messages": [m.model_dump() for m in messages],
            "temperature": temperature,
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        for attempt in range(3):
            try:
                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.post(f"{self.base_url}/chat/completions", headers=headers, json=body)
                    resp.raise_for_status()
                    data = resp.json()
                    return str(data["choices"][0]["message"]["content"] or "")
            except (httpx.HTTPError, ValueError):
                if attempt == 2:
                    raise
                await asyncio.sleep(0.5 * (2**attempt))
        return ""


class ArenaMockLLMClient(BaseLLMClient):
    """Deterministic LLM simulator for prompt comparison battles."""

    async def generate(self, messages: List[ChatMessage], temperature: float = 0.2) -> str:
        _ = temperature
        sys_txt = "\n".join(m.content for m in messages if m.role == "system")
        user_txt = "\n".join(m.content for m in messages if m.role == "user")
        if "structured" in sys_txt.lower() or "step-by-step" in sys_txt.lower():
            return (
                f"[Structured Response] Verified plan for '{user_txt[:60]}':\n"
                "1. Validate schema & boundaries.\n"
                "2. Check telemetry logs.\n"
                "3. Apply parameterized guardrails and regression tests."
            )
        return f"Quick answer for '{user_txt[:60]}': check logs and fix the function."
