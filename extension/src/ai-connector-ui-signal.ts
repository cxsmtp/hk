// The second signal of the AI connector guard (ai-connector-guard.ts): on an AI site, a click on its "connect a data
// source" UI (the connector catalogue's connector_ui_selectors: a Connectors settings link, a connector dialog's Connect
// button, ...) is reported to the service worker, which uses it to name the AI app of a consent page opened from this tab
// right after, when the consent's redirect_uri is not in the catalogue. Nothing of the page is sent: only the app id.

import { hostMatches } from "./ai-connector-guard";
import { resolveConnectorCatalogue, type ConnectorAiApp, type ConnectorCatalogue } from "./catalogue/connector-catalogue";

export function connectorAppForHost(host: string, catalogue: ConnectorCatalogue): ConnectorAiApp | null {
  return catalogue.ai_apps.find((app) => app.site_hosts.length && hostMatches(host, app.site_hosts)) || null;
}

/** Whether the clicked element is (inside) one of the app's connector UI elements. */
export function isConnectorUiTarget(target: EventTarget | null, selectors: string[]): boolean {
  const element = target && (target as Element).closest ? (target as Element) : null;
  if (!element) return false;
  for (const selector of selectors) {
    try {
      if (element.closest(selector)) return true;
    } catch {
      // An invalid selector from the catalogue: skipped.
    }
  }
  return false;
}

export function installConnectorUiSignal(
  doc: Document,
  host: string,
  catalogue: ConnectorCatalogue,
  send: (appId: string) => void,
): boolean {
  const app = connectorAppForHost(host, catalogue);
  if (!app || !app.connector_ui_selectors.length) return false;
  let lastSentAt = 0;
  doc.addEventListener(
    "click",
    (event) => {
      if (!isConnectorUiTarget(event.target, app.connector_ui_selectors)) return;
      const now = Date.now();
      if (now - lastSentAt < 2000) return;
      lastSentAt = now;
      send(app.id);
    },
    { capture: true },
  );
  return true;
}

/** Content-script entry: read the synced catalogue (else the built-in one) and listen on this AI site. */
export async function startConnectorUiSignal(): Promise<void> {
  if (typeof chrome === "undefined" || !chrome.runtime?.sendMessage) return;
  let cached: unknown = null;
  try {
    cached = (await chrome.storage.local.get(["catalogueCache"]))?.catalogueCache;
  } catch {
    cached = null;
  }
  installConnectorUiSignal(document, location.hostname, resolveConnectorCatalogue(cached), (appId) => {
    try {
      chrome.runtime.sendMessage({ type: "AI_CONNECTOR_UI_SIGNAL", appId }, () => void chrome.runtime.lastError);
    } catch {
      // The extension was reloaded: nothing to report to.
    }
  });
}
