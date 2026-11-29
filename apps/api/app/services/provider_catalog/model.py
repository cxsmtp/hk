from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProviderCatalogObject:
    """One AI application or provider in the canonical catalogue.

    ``known_domains`` are hosts whose traffic is AI usage on its own (``*.x.com`` also matches ``x.com``).
    ``shared_domains`` are hosts that also serve non-AI traffic (slack.com, notion.so, m365.cloud.microsoft ...):
    they identify the application only together with one of ``ai_paths`` or browser evidence, and they are never
    pushed to the browser extension as block/allow targets for the AI application.
    """

    provider_id: str
    canonical_name: str
    provider_type: str
    deployment_surfaces: tuple[str, ...]
    known_domains: tuple[str, ...]
    known_api_endpoints: tuple[str, ...]
    known_process_names: tuple[str, ...]
    known_model_names: tuple[str, ...]
    known_tool_names: tuple[str, ...]
    aliases: tuple[str, ...]
    trust_level: str
    default_risk_hint: str
    vendor: str = "Unknown"
    category: str = "chat_assistant"
    shared_domains: tuple[str, ...] = ()
    ai_paths: tuple[str, ...] = ()

    @property
    def shared_host(self) -> bool:
        return bool(self.shared_domains)

    @property
    def ai_only(self) -> bool:
        return not self.shared_domains
