import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const policyState = vi.hoisted(() => ({ policy: null as unknown, events: [] as Record<string, unknown>[] }));

vi.mock("./policy-sync", () => ({
  getCachedPolicy: vi.fn(async () => policyState.policy),
  getCachedCatalogue: vi.fn(async () => null),
}));

vi.mock("./telemetry", () => ({
  enqueueTelemetryEvent: vi.fn(async (event: Record<string, unknown>) => {
    policyState.events.push(event);
  }),
}));

import { CONNECTOR_ALLOW_RULE_ID_BASE } from "./ai-connector-guard";
import { __aiConnectorRuntimeTestHooks, handleConnectorMessage, handleConnectorNavigation } from "./ai-connector-runtime";

const EXTENSION_ID = "hawkextensionid";
const enc = encodeURIComponent;
const CHATGPT_DRIVE =
  "https://accounts.google.com/o/oauth2/v2/auth?client_id=123-abc.apps.googleusercontent.com" +
  `&redirect_uri=${enc("https://chatgpt.com/connector_platform_oauth_redirect")}` +
  `&scope=${enc("openid https://www.googleapis.com/auth/drive.readonly")}&state=SECRET_STATE&login_hint=alex%40example.com`;
const CHATGPT_SIGN_IN =
  "https://accounts.google.com/o/oauth2/v2/auth?client_id=123-abc.apps.googleusercontent.com" +
  `&redirect_uri=${enc("https://auth.openai.com/callback")}&scope=${enc("openid email profile")}&state=x`;

type Mocks = {
  update: ReturnType<typeof vi.fn>;
  remove: ReturnType<typeof vi.fn>;
  updateSessionRules: ReturnType<typeof vi.fn>;
  session: Record<string, unknown>;
};

function installChrome(): Mocks {
  const session: Record<string, unknown> = {};
  const mocks: Mocks = {
    update: vi.fn(async () => undefined),
    remove: vi.fn(async () => undefined),
    updateSessionRules: vi.fn(async () => undefined),
    session,
  };
  vi.stubGlobal("chrome", {
    runtime: { id: EXTENSION_ID, getURL: (path: string) => `chrome-extension://${EXTENSION_ID}/${path}` },
    tabs: { update: mocks.update, remove: mocks.remove },
    declarativeNetRequest: { getSessionRules: vi.fn(async () => []), updateSessionRules: mocks.updateSessionRules },
    storage: {
      session: {
        get: vi.fn(async (keys: string[]) => Object.fromEntries(keys.filter((key) => key in session).map((key) => [key, session[key]]))),
        set: vi.fn(async (items: Record<string, unknown>) => Object.assign(session, items)),
      },
    },
  });
  return mocks;
}

function send(message: Record<string, unknown>, sender: chrome.runtime.MessageSender): Promise<{ ok: boolean; error?: string }> {
  return new Promise((resolve) => {
    handleConnectorMessage(message, sender, (response) => resolve(response as { ok: boolean; error?: string }));
  });
}

const tab = (id: number, openerTabId?: number) => ({ id, openerTabId }) as chrome.tabs.Tab;

beforeEach(() => {
  __aiConnectorRuntimeTestHooks.reset();
  policyState.events = [];
  policyState.policy = { policy_version: "pv-1", ai_connector_policy: { enabled: true, default_action: "warn" } };
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("AI connector guard in the service worker", () => {
  it("sends a blocked consent to blocked.html and reports it without any query value", async () => {
    const mocks = installChrome();
    policyState.policy = { ai_connector_policy: { default_action: "warn", source_actions: { google_drive: "block" } } };
    await handleConnectorNavigation(5, tab(5), CHATGPT_DRIVE);
    expect(mocks.update).toHaveBeenCalledWith(5, {
      url: `chrome-extension://${EXTENSION_ID}/blocked.html?reason=ai_connector&source=google_drive&app=chatgpt`,
    });
    expect(policyState.events).toHaveLength(1);
    const event = policyState.events[0];
    expect(event).toMatchObject({
      event_type: "ai_connector_connect_attempt",
      domain: "chatgpt.com",
      connector_source: "google_drive",
      connector_ai_app: "chatgpt",
      connector_provider: "google",
      connector_decision: "block",
      connector_matched_by: "redirect_uri",
      connector_redirect_host: "chatgpt.com",
    });
    const serialized = JSON.stringify(event);
    for (const secret of ["SECRET_STATE", "alex", "123-abc", "drive.readonly"]) expect(serialized).not.toContain(secret);
    expect(String(event.url)).toBe("https://accounts.google.com/o/oauth2/v2/auth?client_id=&redirect_uri=&scope=&state=&login_hint=");
  });

  it("warns, then lets only that tab through for a few minutes after Continue", async () => {
    const mocks = installChrome();
    await handleConnectorNavigation(9, tab(9, 3), CHATGPT_DRIVE);
    const pageUrl = String(mocks.update.mock.calls[0][1].url);
    expect(pageUrl).toMatch(/blocked\.html\?reason=ai_connector&source=google_drive&app=chatgpt&mode=warn&token=[0-9a-f]{32}$/);
    const token = new URL(pageUrl).searchParams.get("token");
    expect(policyState.events.map((event) => event.connector_decision)).toEqual(["warn"]);

    const pageSender = { id: EXTENSION_ID, url: pageUrl, tab: tab(9, 3) } as chrome.runtime.MessageSender;
    // Another tab, or a web page, cannot use the token.
    expect(await send({ type: "AI_CONNECTOR_CONTINUE", token }, { ...pageSender, tab: tab(10) })).toMatchObject({ ok: false });
    expect(await send({ type: "AI_CONNECTOR_CONTINUE", token }, { ...pageSender, url: "https://chatgpt.com/" })).toEqual({ ok: false, error: "Not allowed" });

    expect(await send({ type: "AI_CONNECTOR_CONTINUE", token }, pageSender)).toEqual({ ok: true });
    expect(mocks.updateSessionRules).toHaveBeenCalledWith({
      removeRuleIds: [CONNECTOR_ALLOW_RULE_ID_BASE],
      addRules: [
        {
          id: CONNECTOR_ALLOW_RULE_ID_BASE,
          priority: 100,
          action: { type: "allow" },
          condition: { tabIds: [9], requestDomains: ["accounts.google.com"], resourceTypes: ["main_frame"] },
        },
      ],
    });
    expect(mocks.update).toHaveBeenLastCalledWith(9, { url: CHATGPT_DRIVE });
    expect(policyState.events.map((event) => event.connector_decision)).toEqual(["warn", "warn_continued"]);

    // The consent loads again in that tab: let through, nothing more reported.
    mocks.update.mockClear();
    await handleConnectorNavigation(9, tab(9, 3), CHATGPT_DRIVE);
    expect(mocks.update).not.toHaveBeenCalled();
    // The token is single use.
    expect(await send({ type: "AI_CONNECTOR_CONTINUE", token }, pageSender)).toMatchObject({ ok: false });
  });

  it("on Cancel closes a pop-up consent, or takes the tab back to the AI app", async () => {
    const mocks = installChrome();
    await handleConnectorNavigation(4, tab(4, 2), CHATGPT_DRIVE);
    let pageUrl = String(mocks.update.mock.calls[0][1].url);
    let token = new URL(pageUrl).searchParams.get("token");
    expect(await send({ type: "AI_CONNECTOR_CANCEL", token }, { id: EXTENSION_ID, url: pageUrl, tab: tab(4, 2) })).toEqual({ ok: true });
    expect(mocks.remove).toHaveBeenCalledWith(4);

    mocks.update.mockClear();
    __aiConnectorRuntimeTestHooks.reset();
    await handleConnectorNavigation(6, tab(6), CHATGPT_DRIVE);
    pageUrl = String(mocks.update.mock.calls[0][1].url);
    token = new URL(pageUrl).searchParams.get("token");
    expect(await send({ type: "AI_CONNECTOR_CANCEL", token }, { id: EXTENSION_ID, url: pageUrl, tab: tab(6) })).toEqual({ ok: true });
    expect(mocks.update).toHaveBeenLastCalledWith(6, { url: "https://chatgpt.com/" });
    expect(policyState.events.at(-1)?.connector_decision).toBe("warn_cancelled");
  });

  it("leaves sign-ins alone, reports allowed connections only, and does nothing when signed out", async () => {
    const mocks = installChrome();
    await handleConnectorNavigation(1, tab(1), CHATGPT_SIGN_IN);
    await handleConnectorNavigation(1, tab(1), "https://chatgpt.com/");
    expect(mocks.update).not.toHaveBeenCalled();
    expect(policyState.events).toEqual([]);

    policyState.policy = { ai_connector_policy: { default_action: "allow" } };
    await handleConnectorNavigation(2, tab(2), CHATGPT_DRIVE);
    expect(mocks.update).not.toHaveBeenCalled();
    expect(policyState.events.map((event) => event.connector_decision)).toEqual(["allow"]);

    policyState.policy = null;
    policyState.events = [];
    __aiConnectorRuntimeTestHooks.reset();
    await handleConnectorNavigation(3, tab(3), CHATGPT_DRIVE);
    expect(mocks.update).not.toHaveBeenCalled();
    expect(policyState.events).toEqual([]);
  });

  it("names the AI app from the connector UI signal of the opener tab when the redirect is not catalogued", async () => {
    const mocks = installChrome();
    const unknownRedirect = CHATGPT_DRIVE.replace(enc("https://chatgpt.com/connector_platform_oauth_redirect"), enc("https://connectors.example-proxy.net/cb"));
    await handleConnectorNavigation(8, tab(8, 7), unknownRedirect);
    expect(mocks.update).not.toHaveBeenCalled();

    expect(await send({ type: "AI_CONNECTOR_UI_SIGNAL", appId: "claude" }, { tab: tab(7) } as chrome.runtime.MessageSender)).toEqual({ ok: true });
    await handleConnectorNavigation(8, tab(8, 7), unknownRedirect);
    expect(String(mocks.update.mock.calls[0][1].url)).toContain("source=google_drive&app=claude&mode=warn");
    expect(policyState.events[0]).toMatchObject({ connector_ai_app: "claude", connector_matched_by: "connector_ui", domain: "claude.ai" });
  });
});
