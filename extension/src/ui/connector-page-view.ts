import { CONNECTOR_REASON } from "../ai-connector-guard";
import { BUILTIN_CONNECTOR_CATALOGUE, dataSourceLabel, DATA_SOURCES, type ConnectorCatalogue } from "../catalogue/connector-catalogue";
import { displayPolicyVersion } from "./banner";

/**
 * Hawk AI's page in place of an AI connector consent (blocked.html?reason=ai_connector): "Connecting Google Drive to
 * ChatGPT is not allowed by your company's AI policy", or, in warn mode, a warning with Cancel and Continue. Only ids
 * come from the URL; the names shown come from the connector catalogue, and everything is set as text.
 */

export const CONNECTOR_PAGE_ROOT_ID = "hawk-ai-connector-page";

export type ConnectorPageParams = {
  source: string;
  appId: string;
  mode: "block" | "warn";
  token: string;
};

export type ConnectorPageInput = ConnectorPageParams & {
  catalogue?: ConnectorCatalogue;
  policyVersion?: string;
  onContinue?: () => void;
  onCancel?: () => void;
  error?: string;
};

/** The connector page's parameters, or null when the page is not one (a blocked AI site). */
export function connectorParamsFromSearch(search: string): ConnectorPageParams | null {
  let params: URLSearchParams;
  try {
    params = new URLSearchParams(search);
  } catch {
    return null;
  }
  if (params.get("reason") !== CONNECTOR_REASON) return null;
  const source = String(params.get("source") || "");
  const appId = String(params.get("app") || "");
  const token = String(params.get("token") || "");
  return {
    source: source in DATA_SOURCES ? source : "other",
    appId: /^[a-z0-9][a-z0-9_]{1,39}$/.test(appId) ? appId : "",
    mode: params.get("mode") === "warn" && /^[a-f0-9]{32}$/.test(token) ? "warn" : "block",
    token: /^[a-f0-9]{32}$/.test(token) ? token : "",
  };
}

export function connectorMessage(sourceLabel: string, appName: string, mode: "block" | "warn"): { title: string; lead: string } {
  if (mode === "warn") {
    return {
      title: `Connect ${sourceLabel} to ${appName}?`,
      lead: `Once connected, ${appName} reads your ${sourceLabel} data on its own servers, where your company's controls cannot see it. Your company's AI policy asks you to check before you connect company data to an AI assistant.`,
    };
  }
  return {
    title: "This connection is blocked",
    lead: `Connecting ${sourceLabel} to ${appName} is not allowed by your company's AI policy.`,
  };
}

function el<K extends keyof HTMLElementTagNameMap>(doc: Document, tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function renderConnectorPage(root: HTMLElement, input: ConnectorPageInput): void {
  const doc = root.ownerDocument;
  const catalogue = input.catalogue || BUILTIN_CONNECTOR_CATALOGUE;
  const sourceLabel = dataSourceLabel(input.source);
  const appName = catalogue.ai_apps.find((app) => app.id === input.appId)?.name || "an AI assistant";
  const { title, lead } = connectorMessage(sourceLabel, appName, input.mode);
  root.replaceChildren();
  root.id = CONNECTOR_PAGE_ROOT_ID;

  const card = el(doc, "main", "card");
  card.setAttribute("data-testid", "hawk-connector-page");
  card.setAttribute("data-mode", input.mode);
  const brand = el(doc, "div", "brand");
  brand.appendChild(el(doc, "span", "brand-mark", "H"));
  brand.appendChild(el(doc, "span", "brand-name", "Hawk AI"));
  const leadNode = el(doc, "p", "lead", lead);
  leadNode.setAttribute("data-testid", "hawk-connector-message");
  card.append(brand, el(doc, "h1", "title", title), leadNode);

  if (input.mode === "warn") {
    const actions = el(doc, "div", "actions");
    actions.style.display = "flex";
    actions.style.gap = "8px";
    actions.style.margin = "0 0 16px";
    const cancel = el(doc, "button", "button-primary", "Cancel");
    cancel.type = "button";
    cancel.setAttribute("data-testid", "hawk-connector-cancel");
    cancel.addEventListener("click", () => input.onCancel?.());
    const proceed = el(doc, "button", "button-secondary", `Continue and connect ${sourceLabel}`);
    proceed.type = "button";
    proceed.setAttribute("data-testid", "hawk-connector-continue");
    proceed.disabled = !input.token;
    proceed.addEventListener("click", () => input.onContinue?.());
    actions.append(cancel, proceed);
    card.appendChild(actions);
    card.appendChild(el(doc, "p", "help", "If you continue, your company's security team is told that the connection was made."));
  } else {
    card.appendChild(el(doc, "p", "help", "If you need this connection for your work, contact your IT or security team."));
  }
  if (input.error) {
    const error = el(doc, "p", "help", input.error);
    error.setAttribute("role", "alert");
    card.appendChild(error);
  }
  const version = displayPolicyVersion(input.policyVersion);
  card.appendChild(el(doc, "p", "meta", version ? `Policy version: ${version}` : "Enforced by Hawk AI on behalf of your company."));
  root.appendChild(card);
  doc.title = input.mode === "warn" ? `Check before you connect | Hawk AI` : `Connection blocked | Hawk AI`;
}
