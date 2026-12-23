/**
 * The Knowledge Center: Cyquake's documentation site for Hawk AI, outside the console. Access is approved per company
 * by Cyquake; the console only links to it. A topic is https://docs.cyquake.com/t/<topic>, a section <topic>#<section>.
 */
export const DOCS_URL = "https://docs.cyquake.com";

/** Its name, wherever the console links to it. */
export const DOCS_NAME = "Knowledge Center";

/** The Knowledge Center's address for a topic and, optionally, one of its sections; its first page without a topic. */
export function docsUrl(topic, section) {
  if (!topic) return DOCS_URL;
  return `${DOCS_URL}/t/${encodeURIComponent(topic)}${section ? `#${encodeURIComponent(section)}` : ""}`;
}

/** Short names the console's own Knowledge center took (/settings/guide/people), and the topic each one opened. */
export const OLD_GUIDE_ALIASES = {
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
  "value-report": "licence",
};

/**
 * next.config.mjs: the console's old Knowledge center addresses (bookmarks, printed guides, older messages) go to the
 * Knowledge Center. The browser keeps the #section of the address across the redirect.
 */
export function oldGuideRedirects() {
  return [
    ...Object.entries(OLD_GUIDE_ALIASES).map(([alias, topic]) => ({ source: `/settings/guide/${alias}`, destination: docsUrl(topic), permanent: true })),
    { source: "/settings/guide", destination: DOCS_URL, permanent: true },
    { source: "/settings/guide/:topic", destination: `${DOCS_URL}/t/:topic`, permanent: true },
  ];
}
