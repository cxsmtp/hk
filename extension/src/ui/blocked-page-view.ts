import { cleanDomain } from "../blocked-site-rules";
import { displayPolicyVersion } from "./banner";

/**
 * The Hawk AI page shown in a tab in place of an AI site that company policy blocks. Everything taken from the URL
 * or the policy is set as text (never as HTML), and the domain must be a plain host name to be shown at all.
 */

export const BLOCKED_PAGE_ROOT_ID = "hawk-blocked-site-page";
const MAX_ALTERNATIVES = 4;

export type BlockedPageInput = {
  /** The blocked site's host, as given in the page URL. Anything that is not a host name is not shown. */
  domain: string;
  policyVersion?: string;
  /** Approved AI tools the company offers instead (host names). */
  alternatives?: string[];
  /** Set when the organisation's Hawk AI licence is full (licence-state.ts): shown in place of the policy text. */
  licenceMessage?: string;
};

export function blockedDomainFromSearch(search: string): string {
  try {
    return cleanDomain(new URLSearchParams(search).get("domain"));
  } catch {
    return "";
  }
}

export function approvedAlternatives(input: {
  blockedDomain: string;
  approvedDomains: string[];
  aiDomains: string[];
}): string[] {
  const isAi = (domain: string) => input.aiDomains.some((ai) => domain === ai || domain.endsWith(`.${ai}`));
  const blocked = cleanDomain(input.blockedDomain);
  const result: string[] = [];
  for (const raw of input.approvedDomains || []) {
    const domain = cleanDomain(raw);
    if (!domain || result.includes(domain)) continue;
    if (domain === "localhost" || domain.endsWith(".localhost") || /^[\d.]+$/.test(domain)) continue;
    if (blocked && (domain === blocked || domain.endsWith(`.${blocked}`) || blocked.endsWith(`.${domain}`))) continue;
    if (!isAi(domain)) continue;
    result.push(domain);
    if (result.length >= MAX_ALTERNATIVES) break;
  }
  return result;
}

function el<K extends keyof HTMLElementTagNameMap>(doc: Document, tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function renderBlockedPage(root: HTMLElement, input: BlockedPageInput): void {
  const doc = root.ownerDocument;
  const domain = cleanDomain(input.domain);
  root.replaceChildren();
  root.id = BLOCKED_PAGE_ROOT_ID;

  const card = el(doc, "main", "card");
  card.setAttribute("data-testid", "hawk-blocked-page");

  const brand = el(doc, "div", "brand");
  brand.appendChild(el(doc, "span", "brand-mark", "H"));
  brand.appendChild(el(doc, "span", "brand-name", "Hawk AI"));

  const licenceMessage = String(input.licenceMessage || "").trim();
  const title = el(doc, "h1", "title", licenceMessage ? "Hawk AI licence is full" : "This AI site is blocked");

  const lead = el(doc, "p", "lead");
  if (licenceMessage) {
    lead.textContent = licenceMessage;
    lead.setAttribute("data-testid", "hawk-licence-full");
  } else if (domain) {
    const site = el(doc, "strong", "domain", domain);
    site.setAttribute("data-testid", "hawk-blocked-domain");
    lead.append(site, " is blocked by your company's AI usage policy.");
  } else {
    lead.textContent = "This site is blocked by your company's AI usage policy.";
  }

  card.append(brand, title, lead);

  const alternatives = licenceMessage ? [] : (input.alternatives || []).map(cleanDomain).filter(Boolean);
  if (alternatives.length) {
    const section = el(doc, "section", "alternatives");
    section.setAttribute("data-testid", "hawk-blocked-alternatives");
    section.appendChild(el(doc, "h2", "section-title", "Approved AI tools you can use instead"));
    const list = el(doc, "ul", "alt-list");
    for (const alt of alternatives) {
      const item = el(doc, "li");
      const link = el(doc, "a", "alt-link", alt);
      link.href = `https://${alt}/`;
      link.rel = "noopener noreferrer";
      item.appendChild(link);
      list.appendChild(item);
    }
    section.appendChild(list);
    card.appendChild(section);
  }

  card.appendChild(el(
    doc,
    "p",
    "help",
    "If you need this site for your work, contact your IT or security team.",
  ));

  const version = displayPolicyVersion(input.policyVersion);
  card.appendChild(el(
    doc,
    "p",
    "meta",
    version ? `Policy version: ${version}` : "Enforced by Hawk AI on behalf of your company.",
  ));

  root.appendChild(card);
  doc.title = domain ? `${domain} is blocked | Hawk AI` : "Site blocked | Hawk AI";
}
