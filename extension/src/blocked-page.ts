import { getCachedCatalogue, getCachedPolicy, SUPPORTED_AI_DOMAINS } from "./policy-sync";
import { licenceBlockedMessage } from "./licence-state";
import { resolveConnectorCatalogue } from "./catalogue/connector-catalogue";
import { approvedAlternatives, blockedDomainFromSearch, renderBlockedPage } from "./ui/blocked-page-view";
import { isUnprotectedBlockSearch } from "./unprotected-block";
import { connectorParamsFromSearch, renderConnectorPage, type ConnectorPageParams } from "./ui/connector-page-view";

// Entry point of blocked.html: the page the service worker shows in place of an AI site that policy blocks, or of an
// AI connector consent ("Connect Google Drive" in ChatGPT, ...) that policy blocks or warns on (?reason=ai_connector).
async function showConnectorPage(root: HTMLElement, params: ConnectorPageParams): Promise<void> {
  const catalogue = resolveConnectorCatalogue(await getCachedCatalogue().catch(() => null));
  const policy = await getCachedPolicy().catch(() => null);
  const render = (error = "") => renderConnectorPage(root, {
    ...params,
    catalogue,
    policyVersion: policy?.policy_version,
    error,
    onContinue: () => {
      chrome.runtime.sendMessage({ type: "AI_CONNECTOR_CONTINUE", token: params.token }, (response) => {
        if (!response?.ok) render(String(response?.error || "The connection could not continue."));
      });
    },
    onCancel: () => {
      chrome.runtime.sendMessage({ type: "AI_CONNECTOR_CANCEL", token: params.token }, () => undefined);
    },
  });
  render();
}

async function main(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) return;
  const connector = connectorParamsFromSearch(window.location.search);
  if (connector) {
    await showConnectorPage(root, connector);
    return;
  }
  const domain = blockedDomainFromSearch(window.location.search);
  if (isUnprotectedBlockSearch(window.location.search)) {
    // Managed option block_ai_sites_when_unprotected: protection is not active in this browser yet.
    renderBlockedPage(root, {
      domain,
      unprotected: true,
      onSignIn: () => {
        chrome.runtime.sendMessage({ type: "OPEN_OPTIONS" }, () => undefined);
      },
    });
    return;
  }
  renderBlockedPage(root, { domain });

  const policy = await getCachedPolicy().catch(() => null);
  if (!policy) return;
  const aiDomains = Array.from(new Set([...(policy.ai_domains || []), ...SUPPORTED_AI_DOMAINS]));
  renderBlockedPage(root, {
    domain,
    licenceMessage: licenceBlockedMessage(policy),
    policyVersion: policy.policy_version,
    alternatives: approvedAlternatives({
      blockedDomain: domain,
      approvedDomains: policy.approved_domains,
      aiDomains,
    }),
  });
}

void main();
