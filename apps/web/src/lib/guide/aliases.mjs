/**
 * Short names people type for a guide topic, and the topic each one opens (Settings → Guide). next.config.mjs
 * redirects /settings/guide/<short name> to /settings/guide/<topic> instead of the "page not found" page; the browser
 * keeps the #section of the address across the redirect. A short name is never a topic's own slug.
 */
export const GUIDE_SLUG_ALIASES = {
  people: "people-and-access",
  access: "people-and-access",
  users: "people-and-access",
  audit: "audit-and-evidence",
  evidence: "audit-and-evidence",
  approvals: "ai-system-approvals",
  "self-check": "self-check-and-help",
  selfcheck: "self-check-and-help",
  help: "self-check-and-help",
  sso: "single-sign-on",
  alerts: "alerts-and-siem",
  siem: "alerts-and-siem",
  extension: "browser-extension-rollout",
  "browser-extension": "browser-extension-rollout",
  license: "licence",
  "first-run": "first-sign-in",
};

/** The redirects for next.config.mjs. */
export function guideAliasRedirects() {
  return Object.entries(GUIDE_SLUG_ALIASES).map(([alias, slug]) => ({
    source: `/settings/guide/${alias}`,
    destination: `/settings/guide/${slug}`,
    permanent: false,
  }));
}
