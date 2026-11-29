import { getCachedPolicy, SUPPORTED_AI_DOMAINS } from "./policy-sync";
import { approvedAlternatives, blockedDomainFromSearch, renderBlockedPage } from "./ui/blocked-page-view";

// Entry point of blocked.html: the page the service worker shows in place of an AI site that policy blocks.
async function main(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) return;
  const domain = blockedDomainFromSearch(window.location.search);
  renderBlockedPage(root, { domain });

  const policy = await getCachedPolicy().catch(() => null);
  if (!policy) return;
  const aiDomains = Array.from(new Set([...(policy.ai_domains || []), ...SUPPORTED_AI_DOMAINS]));
  renderBlockedPage(root, {
    domain,
    policyVersion: policy.policy_version,
    alternatives: approvedAlternatives({
      blockedDomain: domain,
      approvedDomains: policy.approved_domains,
      aiDomains,
    }),
  });
}

void main();
