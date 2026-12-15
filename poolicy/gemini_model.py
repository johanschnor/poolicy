"""Optional Gemini adapter (google-genai) for ChatModel in agent_loop.

Needs:  pip install -r requirements-gemini.txt   and   GEMINI_API_KEY in the environment.
The rest of poolicy does not depend on this file. The adapter only translates formats; all security
lives in agent_loop and GuardrailProxy.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

from .agent_loop import ModelTurn, ToolCall

DEFAULT_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")


class GeminiModel:
    def __init__(self, model: str = DEFAULT_MODEL, client: Any = None, temperature: float = 0.0,
                 max_retries: int = 3, sleep=time.sleep):
        from google import genai  # imported only here, so the rest of the project does not need the SDK
        from google.genai import types
        self._t = types
        self._client = client or genai.Client()
        self.model = model
        self._temperature = temperature
        self._contents: list[Any] = []
        self._config: Any = None
        self._max_retries = max_retries
        self._sleep = sleep

    def start(self, system: str, user_text: str, tools: list[dict[str, Any]]) -> None:
        t = self._t
        decls = [t.FunctionDeclaration(name=x["name"], description=x["description"],
                                       # JSON Schema is sent as it is: items, enum and free-form objects
                                       # (e.g. filters in query_table) are lost in a translation.
                                       parameters_json_schema=x["parameters"]) for x in tools]
        self._config = t.GenerateContentConfig(
            system_instruction=system,
            tools=[t.Tool(function_declarations=decls)],
            # We control the loop ourselves: the SDK must never call a function on its own.
            automatic_function_calling=t.AutomaticFunctionCallingConfig(disable=True),
            temperature=self._temperature,
        )
        self._contents = [t.Content(role="user", parts=[t.Part.from_text(text=user_text)])]

    def step(self) -> ModelTurn:
        resp = self._generate_with_retry()
        if not resp.candidates or resp.candidates[0].content is None:
            raise RuntimeError(f"Empty reply from Gemini (prompt_feedback={resp.prompt_feedback})")
        content = resp.candidates[0].content
        self._contents.append(content)
        parts = content.parts or []
        calls = tuple(ToolCall(p.function_call.name, dict(p.function_call.args or {}),
                               getattr(p.function_call, "id", None))
                      for p in parts if p.function_call)
        text = "".join(p.text for p in parts if getattr(p, "text", None) and not getattr(p, "thought", False))
        return ModelTurn(text=text, tool_calls=calls)

    def _generate_with_retry(self):
        """Rate limits (429) and overload (500/503) often pass: wait and try again."""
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
