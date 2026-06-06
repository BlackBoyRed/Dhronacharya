"""
Model-agnostic AI engine.
Supports Anthropic, OpenAI-compatible APIs (OpenAI, Groq, Ollama, OpenRouter, custom).
Streams responses and maintains conversation history.
"""

import json
import time
from typing import Generator, Optional
from dataclasses import dataclass, field

import httpx

from config.settings import PROVIDERS


@dataclass
class Message:
    role: str  # "user" | "assistant" | "system"
    content: str


@dataclass
class AISession:
    provider: str
    model: str
    system_prompt: str
    history: list[Message] = field(default_factory=list)
    total_tokens: int = 0

    def add_user(self, content: str):
        self.history.append(Message("user", content))

    def add_assistant(self, content: str):
        self.history.append(Message("assistant", content))

    def clear_history(self):
        self.history.clear()


class AIEngine:
    def __init__(self, config: dict):
        self.config = config
        self.provider_id = config.get("ai_provider", "anthropic")
        self.provider = PROVIDERS.get(self.provider_id, PROVIDERS["openai"])
        self.model = config.get("ai_model") or self.provider["default_model"]
        self.api_key = config.get("api_key", "")
        self.base_url = config.get("api_base_url") or self.provider["base_url"]
        self.max_tokens = config.get("max_tokens", 4096)
        self.temperature = config.get("temperature", 0.2)
        self.timeout = config.get("timeout", 60)

    def _headers(self) -> dict:
        fmt = self.provider.get("format", "openai")
        if fmt == "anthropic":
            return {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
        else:
            return {
                "Authorization": f"Bearer {self.api_key}",
                "content-type": "application/json",
            }

    def _build_anthropic_payload(self, session: AISession, stream: bool) -> dict:
        messages = [{"role": m.role, "content": m.content} for m in session.history]
        return {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "system": session.system_prompt,
            "messages": messages,
            "stream": stream,
        }

    def _build_openai_payload(self, session: AISession, stream: bool) -> dict:
        messages = [{"role": "system", "content": session.system_prompt}]
        messages += [{"role": m.role, "content": m.content} for m in session.history]
        return {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "messages": messages,
            "stream": stream,
        }

    def _endpoint(self) -> str:
        fmt = self.provider.get("format", "openai")
        if fmt == "anthropic":
            return f"{self.base_url.rstrip('/')}/messages"
        return f"{self.base_url.rstrip('/')}/chat/completions"

    def chat_stream(self, session: AISession) -> Generator[str, None, None]:
        """Yield text chunks as they arrive from the API."""
        fmt = self.provider.get("format", "openai")
        if fmt == "anthropic":
            payload = self._build_anthropic_payload(session, stream=True)
        else:
            payload = self._build_openai_payload(session, stream=True)

        try:
            with httpx.Client(timeout=self.timeout) as client:
                with client.stream(
                    "POST",
                    self._endpoint(),
                    headers=self._headers(),
                    json=payload,
                ) as response:
                    if response.status_code != 200:
                        body = response.read().decode()
                        yield f"\n[AI ERROR {response.status_code}]: {body}\n"
                        return

                    for line in response.iter_lines():
                        if not line or line == "data: [DONE]":
                            continue
                        if line.startswith("data: "):
                            line = line[6:]
                        try:
                            chunk = json.loads(line)
                            text = self._extract_chunk_text(chunk, fmt)
                            if text:
                                yield text
                        except json.JSONDecodeError:
                            continue
        except httpx.ConnectError:
            yield f"\n[CONNECTION ERROR]: Could not reach {self.base_url}. Check your API key and network.\n"
        except httpx.TimeoutException:
            yield f"\n[TIMEOUT]: Request timed out after {self.timeout}s.\n"
        except Exception as e:
            yield f"\n[ERROR]: {str(e)}\n"

    def _extract_chunk_text(self, chunk: dict, fmt: str) -> str:
        try:
            if fmt == "anthropic":
                t = chunk.get("type", "")
                if t == "content_block_delta":
                    return chunk["delta"].get("text", "")
                return ""
            else:
                choices = chunk.get("choices", [])
                if choices:
                    delta = choices[0].get("delta", {})
                    return delta.get("content", "") or ""
                return ""
        except Exception:
            return ""

    def chat(self, session: AISession) -> str:
        """Blocking call — returns full response string."""
        return "".join(self.chat_stream(session))

    def test_connection(self) -> tuple[bool, str]:
        """Quick connectivity check — sends a minimal request."""
        test_session = AISession(
            provider=self.provider_id,
            model=self.model,
            system_prompt="You are a helpful assistant.",
        )
        test_session.add_user("Reply with exactly: OK")
        try:
            response = self.chat(test_session)
            if response and "[AI ERROR" not in response and "[ERROR]" not in response:
                return True, f"Connected to {self.provider['name']} ({self.model})"
            return False, response.strip()
        except Exception as e:
            return False, str(e)
