"""A minimal Python helper for calling the Hawk AI gateway with an application key.

    from hawk_gateway import HawkGateway

    gateway = HawkGateway("https://hawk.example.com", app_key=os.environ["HAWK_APP_KEY"])
    answer = gateway.chat_completions([{"role": "user", "content": "Summarise this claim."}])
    print(answer["choices"][0]["message"]["content"], answer["hawk"]["final_decision"])

The application key (``hk_app_...``) is made on the AI system in the console (Governance → Model & keys). The gateway
checks the prompt, calls the AI system's model and checks the answer; the AI system and policy version come from the
key. A blocked call raises HawkGatewayError with status 403 and Hawk's decision in ``body``. Only dependency: httpx.
"""

from __future__ import annotations

from typing import Any

import httpx


__all__ = ["HawkGateway", "HawkGatewayError"]


class HawkGatewayError(RuntimeError):
    def __init__(self, status: int, body: Any) -> None:
        super().__init__(f"Hawk gateway answered HTTP {status}")
        self.status = status
        self.body = body


class HawkGateway:
    def __init__(
        self,
        api_url: str,
        *,
        app_key: str,
        timeout: float = 60.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not str(app_key or "").startswith("hk_app_"):
            raise ValueError("app_key must be a Hawk application key (hk_app_...)")
        self._client = httpx.Client(
            base_url=api_url.rstrip("/"),
            timeout=timeout,
            transport=transport,
            headers={"Authorization": f"Bearer {app_key}", "X-Hawk-SDK": "hawk-gateway-python/0.1.0"},
        )

    def chat_completions(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        policy_version_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """An OpenAI-style chat completion through the gateway (not streamed)."""

        body: dict[str, Any] = {"messages": messages, "stream": False}
        if model:
            body["model"] = model
        if policy_version_id:
            body["policy_version_id"] = policy_version_id
        if metadata:
            body["metadata"] = metadata
        response = self._client.post("/openai-compatible/v1/chat/completions", json=body)
        try:
            payload = response.json()
        except ValueError:
            payload = response.text
        if response.status_code >= 400:
            raise HawkGatewayError(response.status_code, payload)
        return payload

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HawkGateway":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
