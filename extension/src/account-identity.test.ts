// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chatgpt.com/c/demo"}
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  ACCOUNT_PROBES,
  accountPolicyAction,
  accountTelemetryFields,
  classifyAccount,
  detectAccount,
  extractFromDom,
  extractFromJson,
  normalizeAccountPolicy,
  probeSpecForHost,
  type AccountPolicy,
} from "./account-identity";
import { __contentScriptTestHooks } from "./content-script";
import type { ExtensionPolicy } from "./policy-sync";

const FAKE_TOKEN = "eyJhbGciOiJIUzI1NiJ9.fakefakefake.fakesignature0000";

function policy(overrides: Partial<AccountPolicy> = {}): AccountPolicy {
  return normalizeAccountPolicy({ corporate_domains: ["acme.example"], ...overrides });
}

function jsonResponse(body: unknown, ok = true) {
  return { ok, status: ok ? 200 : 401, json: async () => body };
}

afterEach(() => {
  delete (globalThis as any).chrome;
  document.body.innerHTML = "";
  document.getElementById("ai-control-plane-account-banner")?.remove();
  document.getElementById("ai-control-plane-block-action-banner")?.remove();
  __contentScriptTestHooks.resetAccountState();
});

describe("probe table", () => {
  it("has one data-driven entry per app and maps hosts to apps", () => {
    expect(ACCOUNT_PROBES.map((spec) => spec.app).sort()).toEqual([
      "chatgpt", "claude", "copilot", "deepseek", "gemini", "grok", "m365_copilot", "meta_ai", "mistral", "perplexity",
    ]);
    expect(probeSpecForHost("www.perplexity.ai")?.app).toBe("perplexity");
    expect(probeSpecForHost("chat.mistral.ai")?.app).toBe("mistral");
    expect(probeSpecForHost("chat.deepseek.com")?.app).toBe("deepseek");
    expect(probeSpecForHost("grok.com")?.app).toBe("grok");
    expect(probeSpecForHost("www.meta.ai")?.app).toBe("meta_ai");
    expect(probeSpecForHost("chatgpt.com")?.app).toBe("chatgpt");
    expect(probeSpecForHost("claude.ai")?.app).toBe("claude");
    expect(probeSpecForHost("gemini.google.com")?.app).toBe("gemini");
    expect(probeSpecForHost("copilot.microsoft.com")?.app).toBe("copilot");
    expect(probeSpecForHost("m365.cloud.microsoft")?.app).toBe("m365_copilot");
    expect(probeSpecForHost("example.com")).toBeNull();
  });
});

describe("detectors for more apps", () => {
  it("Perplexity: the email domain from its own session JSON (NextAuth), plan not read", async () => {
    const fetchImpl = vi.fn(async (input: string) => ({
      ok: input === "/api/auth/session",
      status: 200,
      json: async () => ({ user: { name: "Jane", email: "Jane.Doe@Acme.example", image: "x", id: "u1" }, expires: "2027-01-01" }),
    }));
    const found = await detectAccount({ host: "www.perplexity.ai", fetchImpl });
    expect(found).toEqual({
      app: "perplexity", emailDomain: "acme.example", emailLocalPart: "jane.doe", workspaceType: "unknown", workspaceId: "", method: "session_endpoint",
    });
    expect(fetchImpl).toHaveBeenCalledWith("/api/auth/session", expect.objectContaining({ credentials: "same-origin" }));
    const verdict = classifyAccount(found!, policy());
    expect(verdict.classification).toBe("corporate");
    expect(classifyAccount({ ...found!, emailDomain: "gmail.com" }, policy()).classification).toBe("personal");
  });

  it("Perplexity signed out (empty session): unknown, never a guess", async () => {
    const fetchImpl = vi.fn(async () => ({ ok: true, status: 200, json: async () => ({}) }));
    expect(await detectAccount({ host: "perplexity.ai", fetchImpl })).toBeNull();
  });

  it("DeepSeek and Meta AI: consumer services, classified personal by site without reading the account", async () => {
    for (const host of ["chat.deepseek.com", "www.meta.ai"]) {
      const fetchImpl = vi.fn();
      const found = await detectAccount({ host, fetchImpl: fetchImpl as any });
      expect(found?.method).toBe("host_surface");
      expect(found?.workspaceType).toBe("personal");
      expect(found?.emailDomain).toBe("");
      expect(fetchImpl).not.toHaveBeenCalled();
      expect(classifyAccount(found!, policy()).classification).toBe("personal");
    }
  });

  it("Mistral Le Chat and Grok: classified by site only (account not visible)", async () => {
    for (const [host, app] of [["chat.mistral.ai", "mistral"], ["grok.com", "grok"]] as const) {
      const found = await detectAccount({ host });
      expect(found).toMatchObject({ app, method: "host_surface", workspaceType: "unknown", emailDomain: "" });
      expect(classifyAccount(found!, policy()).reason).toBe("account_not_visible");
    }
  });

  it("the extension policy keeps the per-app action for the new apps", () => {
    const normalized = normalizeAccountPolicy({ personal_account_actions: { perplexity: "block", deepseek: "warn", unknown_app: "block" } });
    expect(normalized.personal_account_actions).toEqual({ perplexity: "block", deepseek: "warn" });
  });
});

describe("extraction", () => {
  const chatgptProbe = ACCOUNT_PROBES.find((spec) => spec.app === "chatgpt")!.probes[0] as any;
  const claudeProbe = ACCOUNT_PROBES.find((spec) => spec.app === "claude")!.probes[0] as any;

  it("takes the email, workspace id and plan from the ChatGPT session and nothing else", () => {
    const found = extractFromJson("chatgpt", chatgptProbe, {
      user: { email: "Jane.Doe@Acme.Example", name: "Jane" },
      account: { id: "ws-123", planType: "enterprise" },
      accessToken: FAKE_TOKEN,
    });
    expect(found).toEqual({
      app: "chatgpt",
      emailDomain: "acme.example",
      emailLocalPart: "jane.doe",
      workspaceType: "enterprise",
      workspaceId: "ws-123",
      method: "session_endpoint",
    });
    expect(JSON.stringify(found)).not.toContain(FAKE_TOKEN);
  });

  it("reads a personal ChatGPT plan", () => {
    const found = extractFromJson("chatgpt", chatgptProbe, { user: { email: "jane@gmail.com" }, account: { planType: "plus" } });
    expect(found?.workspaceType).toBe("personal");
  });

  it("returns unknown plan for unrecognised values instead of guessing", () => {
    const found = extractFromJson("chatgpt", chatgptProbe, { user: { email: "jane@acme.example" }, account: { planType: "mystery" } });
    expect(found?.workspaceType).toBe("unknown");
  });

  it("picks the active Claude organization from the cookie, and refuses to pick among several without it", () => {
    const body = {
      email_address: "jane@acme.example",
      memberships: [
        { organization: { uuid: "org-personal", capabilities: ["chat", "claude_pro"] } },
        { organization: { uuid: "org-team", capabilities: ["chat", "raven"] } },
      ],
    };
    const active = extractFromJson("claude", claudeProbe, body, "foo=1; lastActiveOrg=org-team");
    expect(active?.workspaceId).toBe("org-team");
    expect(active?.workspaceType).toBe("team");
    const ambiguous = extractFromJson("claude", claudeProbe, body, "");
    expect(ambiguous?.workspaceId).toBe("");
    expect(ambiguous?.workspaceType).toBe("unknown");
    expect(ambiguous?.emailDomain).toBe("acme.example");
  });

  it("reads the account email from the Google bar label on Gemini", () => {
    document.body.innerHTML = `<a aria-label="Google Account: Jane Doe (jane@gmail.com)" href="#">x</a>`;
    const probe = ACCOUNT_PROBES.find((spec) => spec.app === "gemini")!.probes[0] as any;
    const found = extractFromDom("gemini", probe, document);
    expect(found?.emailDomain).toBe("gmail.com");
    expect(found?.method).toBe("dom_account_label");
  });

  it("returns null when the session endpoint says not signed in, and on errors", async () => {
    expect(await detectAccount({ host: "chatgpt.com", fetchImpl: async () => jsonResponse({}, false) })).toBeNull();
    expect(await detectAccount({ host: "chatgpt.com", fetchImpl: async () => { throw new Error("network"); } })).toBeNull();
  });

  it("uses one same-origin GET for the session endpoint", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ user: { email: "a@acme.example" }, account: { planType: "team" } }));
    const found = await detectAccount({ host: "chatgpt.com", fetchImpl });
    expect(found?.workspaceType).toBe("team");
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const [path, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(path).toBe("/api/auth/session");
    expect(init.method).toBe("GET");
    expect(init.credentials).toBe("same-origin");
  });

  it("classifies the consumer and Microsoft 365 Copilot surfaces by host", async () => {
    expect((await detectAccount({ host: "copilot.microsoft.com" }))?.workspaceType).toBe("personal");
    expect((await detectAccount({ host: "m365.cloud.microsoft" }))?.workspaceType).toBe("enterprise");
  });
});

describe("classification", () => {
  const base = { app: "chatgpt" as const, emailDomain: "", workspaceType: "unknown" as const, workspaceId: "" };

  it("corporate: allowed workspace, or corporate domain with a non-personal plan", () => {
    expect(classifyAccount({ ...base, workspaceId: "ws-1" }, policy({ allowed_workspace_ids: { chatgpt: ["ws-1"] } })).classification).toBe("corporate");
    expect(classifyAccount({ ...base, emailDomain: "acme.example", workspaceType: "enterprise" }, policy()).classification).toBe("corporate");
    expect(classifyAccount({ ...base, emailDomain: "eu.acme.example" }, policy()).reason).toBe("corporate_email_domain");
  });

  it("personal: personal plan even with a work email, consumer domains, other domains, unlisted workspaces", () => {
    expect(classifyAccount({ ...base, emailDomain: "acme.example", workspaceType: "personal" }, policy()).reason).toBe("personal_plan_with_corporate_email");
    expect(classifyAccount({ ...base, emailDomain: "gmail.com" }, policy()).reason).toBe("consumer_email_domain");
    expect(classifyAccount({ ...base, emailDomain: "other.example" }, policy()).reason).toBe("non_corporate_email_domain");
    expect(
      classifyAccount({ ...base, emailDomain: "acme.example", workspaceId: "ws-9", workspaceType: "team" }, policy({ allowed_workspace_ids: { chatgpt: ["ws-1"] } })).reason,
    ).toBe("workspace_not_allowed");
  });

  it("unknown: nothing visible, or no corporate domains configured", () => {
    expect(classifyAccount(base, policy()).classification).toBe("unknown");
    expect(classifyAccount({ ...base, emailDomain: "acme.example" }, normalizeAccountPolicy({})).reason).toBe("no_corporate_domains_configured");
  });

  it("maps the per-app action under the protection mode: Block blocks, Mask warns, Monitor records only", () => {
    const p = policy({ personal_account_actions: { chatgpt: "block" }, unknown_account_action: "warn" });
    const verdict = classifyAccount({ ...base, emailDomain: "gmail.com" }, p);
    expect(accountPolicyAction("chatgpt", verdict, p, "block")).toBe("block");
    expect(accountPolicyAction("chatgpt", verdict, p, "enforce")).toBe("block");
    expect(accountPolicyAction("chatgpt", verdict, p, "mask")).toBe("warn");
    expect(accountPolicyAction("chatgpt", verdict, p, "monitor")).toBe("allow");
    // The old discovery mode is Monitor now.
    expect(accountPolicyAction("chatgpt", verdict, p, "discovery")).toBe("allow");
    expect(accountPolicyAction("claude", verdict, p, "enforce")).toBe("allow");
    const unknown = classifyAccount(base, p);
    expect(accountPolicyAction("chatgpt", unknown, p, "mask")).toBe("warn");
    expect(accountPolicyAction("chatgpt", unknown, p, "monitor")).toBe("allow");
  });

  it("sends the domain and a salted hash of the local part, never the email, token or workspace id", async () => {
    const account = { app: "chatgpt" as const, emailDomain: "acme.example", emailLocalPart: "jane.doe", workspaceType: "team" as const, workspaceId: "ws-secret-id", method: "session_endpoint" as const };
    const fields = await accountTelemetryFields(account, classifyAccount(account, policy()), "allow", "tenant-1");
    const serialized = JSON.stringify(fields);
    expect(fields.account_email_domain).toBe("acme.example");
    expect(fields.account_email_local_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(serialized).not.toContain("jane.doe");
    expect(serialized).not.toContain("ws-secret-id");
    const otherTenant = await accountTelemetryFields(account, classifyAccount(account, policy()), "allow", "tenant-2");
    expect(otherTenant.account_email_local_hash).not.toBe(fields.account_email_local_hash);
  });
});

function extensionPolicy(accountPolicy: AccountPolicy, mode: "enforce" | "discovery" = "enforce"): ExtensionPolicy {
  return {
    tenant_id: "t1",
    platform_mode: mode,
    policy_version: "pv1",
    approved_domains: ["chatgpt.com"],
    blocked_domains: [],
    warn_domains: [],
    critical_domains: [],
    unknown_domain_behavior: "warn",
    interaction_rules: {
      input_checks_enabled: true,
      output_checks_enabled: false,
      sensitive_patterns: [],
      blocked_keywords: [],
      high_risk_terms: [],
      hold_for_backend_on_ambiguous: true,
      backend_allow_confirmation_enabled: false,
    },
    browser_automation_control: {} as ExtensionPolicy["browser_automation_control"],
    intent_aware_action_control: {} as ExtensionPolicy["intent_aware_action_control"],
    account_policy: accountPolicy,
  };
}

function installChrome() {
  const sendMessage = vi.fn((_message: Record<string, unknown>, callback: (response: unknown) => void) => callback({ ok: true }));
  (globalThis as any).chrome = { runtime: { id: "hawk-test", lastError: null, sendMessage } };
  return sendMessage;
}

describe("in-page enforcement", () => {
  const personal = { app: "chatgpt" as const, emailDomain: "gmail.com", emailLocalPart: "jane", workspaceType: "personal" as const, workspaceId: "", method: "session_endpoint" as const };

  it("block: a full-page banner pointing to the corporate account, and prompts are refused while it is up", async () => {
    const sendMessage = installChrome();
    const p = extensionPolicy(policy({ personal_account_actions: { chatgpt: "block" }, corporate_account_hints: { chatgpt: "https://chatgpt.com/?workspace=acme" } }));
    await __contentScriptTestHooks.applyAccountVerdict(p, "chatgpt.com", personal, classifyAccount(personal, p.account_policy!));
    const banner = document.getElementById("ai-control-plane-account-banner");
    expect(banner?.getAttribute("data-hawk-account-mode")).toBe("block");
    expect(banner?.textContent).toContain("Personal ChatGPT accounts are blocked");
    expect(banner?.querySelector("a")?.getAttribute("href")).toBe("https://chatgpt.com/?workspace=acme");

    const resumeSubmission = vi.fn();
    await __contentScriptTestHooks.handleDecision(p, "chatgpt.com", {
      tier: "clear_negative", decision: "allow", reasonCodes: [], inputSignalTypes: [], redactedPreview: "hi",
      promptText: "hi", fileMeta: [], resumeSubmission,
    });
    expect(resumeSubmission).not.toHaveBeenCalled();
    const events = sendMessage.mock.calls.map(([message]) => message as Record<string, any>).filter((m) => m.type === "TELEMETRY_EVENT");
    const detected = events.find((m) => m.payload?.event_type === "ai_account_detected");
    expect(detected?.payload.account_classification).toBe("personal");
    expect(detected?.payload.account_email_domain).toBe("gmail.com");
    expect(JSON.stringify(detected?.payload)).not.toContain("jane");
    expect(events.some((m) => m.payload?.action_taken === "personal_account_block")).toBe(true);
  });

  it("warn: a dismissible banner, prompts still go", async () => {
    installChrome();
    const p = extensionPolicy(policy({ personal_account_actions: { chatgpt: "warn" } }));
    await __contentScriptTestHooks.applyAccountVerdict(p, "chatgpt.com", personal, classifyAccount(personal, p.account_policy!));
    const banner = document.getElementById("ai-control-plane-account-banner");
    expect(banner?.getAttribute("data-hawk-account-mode")).toBe("warn");
    (banner?.querySelector("button") as HTMLButtonElement).click();
    expect(document.getElementById("ai-control-plane-account-banner")).toBeNull();
  });

  it("Mask never blocks a personal account: block becomes a warning", async () => {
    installChrome();
    const p = { ...extensionPolicy(policy({ personal_account_actions: { chatgpt: "block" } }), "discovery"), protection_mode: "mask" as const };
    await __contentScriptTestHooks.applyAccountVerdict(p, "chatgpt.com", personal, classifyAccount(personal, p.account_policy!));
    expect(document.getElementById("ai-control-plane-account-banner")?.getAttribute("data-hawk-account-mode")).toBe("warn");
  });

  it("Monitor (the old discovery) shows nothing and records what the rule would have done", async () => {
    const sendMessage = installChrome();
    __contentScriptTestHooks.resetAccountState();
    const p = extensionPolicy(policy({ personal_account_actions: { chatgpt: "block" } }), "discovery");
    await __contentScriptTestHooks.applyAccountVerdict(p, "chatgpt.com", personal, classifyAccount(personal, p.account_policy!));
    expect(document.getElementById("ai-control-plane-account-banner")).toBeNull();
    const events = sendMessage.mock.calls.map(([message]) => message as Record<string, any>).filter((m) => m.type === "TELEMETRY_EVENT");
    expect(events.find((m) => m.payload?.event_type === "ai_account_detected")?.payload.action_taken).toBe("personal:allow");
  });
});
