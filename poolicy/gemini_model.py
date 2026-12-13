"""Valgfri Gemini-adapter (google-genai) til ChatModel i agent_loop.

Kræver:  pip install -r requirements-gemini.txt   og   GEMINI_API_KEY i miljøet.
Resten af poolicy afhænger ikke af denne fil. Adapteren oversætter kun format; al sikkerhed
ligger i agent_loop og GuardrailProxy.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

from .agent_loop import ModelTurn, ToolCall

DEFAULT_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")

_TYPE_MAP = {"object": "OBJECT", "string": "STRING", "integer": "INTEGER", "number": "NUMBER",
             "boolean": "BOOLEAN", "array": "ARRAY"}


class GeminiModel:
    def __init__(self, model: str = DEFAULT_MODEL, client: Any = None, temperature: float = 0.0,
                 max_retries: int = 3, sleep=time.sleep):
        from google import genai  # importeres først her, så resten af projektet ikke kræver SDK'et
        from google.genai import types
        self._t = types
        self._client = client or genai.Client()
        self.model = model
        self._temperature = temperature
        self._contents: list[Any] = []
        self._config: Any = None
        self._max_retries = max_retries
        self._sleep = sleep

    def _schema(self, s: dict[str, Any]):
        return self._t.Schema(
            type=_TYPE_MAP[s["type"]],
            description=s.get("description"),
            properties={k: self._schema(v) for k, v in s.get("properties", {}).items()} or None,
            required=s.get("required"),
        )

    def start(self, system: str, user_text: str, tools: list[dict[str, Any]]) -> None:
        t = self._t
        decls = [t.FunctionDeclaration(name=x["name"], description=x["description"],
                                       parameters=self._schema(x["parameters"])) for x in tools]
        self._config = t.GenerateContentConfig(
            system_instruction=system,
            tools=[t.Tool(function_declarations=decls)],
            # Vi styrer selv loopet: SDK'et må aldrig kalde en funktion på egen hånd.
            automatic_function_calling=t.AutomaticFunctionCallingConfig(disable=True),
            temperature=self._temperature,
        )
        self._contents = [t.Content(role="user", parts=[t.Part.from_text(text=user_text)])]

    def step(self) -> ModelTurn:
        resp = self._generate_with_retry()
        if not resp.candidates or resp.candidates[0].content is None:
            raise RuntimeError(f"Tomt svar fra Gemini (prompt_feedback={resp.prompt_feedback})")
        content = resp.candidates[0].content
        self._contents.append(content)
        parts = content.parts or []
        calls = tuple(ToolCall(p.function_call.name, dict(p.function_call.args or {}),
                               getattr(p.function_call, "id", None))
                      for p in parts if p.function_call)
        text = "".join(p.text for p in parts if getattr(p, "text", None) and not getattr(p, "thought", False))
        return ModelTurn(text=text, tool_calls=calls)

    def _generate_with_retry(self):
        """Rate limit (429) og overbelastning (500/503) går ofte over: vent og prøv igen."""
        for attempt in range(self._max_retries + 1):
            try:
                return self._client.models.generate_content(model=self.model, contents=self._contents,
                                                            config=self._config)
            except Exception as exc:
                msg = str(exc)
                transient = any(m in msg for m in ("429", "500 ", "503", "UNAVAILABLE", "INTERNAL"))
                if not transient or attempt == self._max_retries:
                    raise
                m = re.search(r"retryDelay['\"]?:\s*['\"]?(\d+(?:\.\d+)?)s", msg)
                self._sleep(min(float(m.group(1)) + 1, 90) if m else 10 * 2 ** attempt)

    def add_tool_results(self, results: list[tuple[ToolCall, dict[str, Any]]]) -> None:
        t = self._t
        parts = [t.Part(function_response=t.FunctionResponse(id=c.id, name=c.name, response=r))
                 for c, r in results]
        self._contents.append(t.Content(role="user", parts=parts))
