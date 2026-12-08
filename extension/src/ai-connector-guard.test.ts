import { describe, expect, it } from "vitest";

import {
  buildConnectorRules,
  connectorDecision,
  connectorPageUrl,
  connectorRuleRegexes,
  continueAllowRule,
  CONNECTOR_RULE_ID_BASE,
  decideMatch,
  matchConnectorConsent,
  normalizeAiConnectorPolicy,
  sanitizeConsentUrl,
  scopeMarkerRegex,
} from "./ai-connector-guard";
import { BUILTIN_CONNECTOR_CATALOGUE, resolveConnectorCatalogue } from "./catalogue/connector-catalogue";

const enc = encodeURIComponent;

function googleAuthorize(redirect: string, scope: string, extra = ""): string {
  return (
    "https://accounts.google.com/o/oauth2/v2/auth?client_id=1234-abc.apps.googleusercontent.com" +
    `&redirect_uri=${enc(redirect)}&response_type=code&scope=${enc(scope)}&state=SECRET-STATE-123&code_challenge=CHALLENGE${extra}`
  );
}

const CHATGPT_DRIVE = googleAuthorize("https://chatgpt.com/connector_platform_oauth_redirect", "https://www.googleapis.com/auth/drive.readonly openid email");
const CHATGPT_SIGN_IN = googleAuthorize("https://auth.openai.com/api/accounts/callback/google", "openid email profile");
const CLAUDE_SIGN_IN = googleAuthorize("https://claude.ai/login/google-auth", "openid email profile");
const ZOOM_DRIVE = googleAuthorize("https://zoom.us/google/oauth/callback", "https://www.googleapis.com/auth/drive.file");
const CLAUDE_ONEDRIVE =
  "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=00000000-1111-2222-3333-444444444444" +
  `&redirect_uri=${enc("https://claude.ai/api/integrations/callback")}&scope=${enc("Files.Read.All offline_access User.Read")}&state=abc`;
const COPILOT_OUTLOOK_SIGN_IN =
  "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize?client_id=abcd1234" +
  `&redirect_uri=${enc("https://copilot.microsoft.com/auth/callback")}&scope=${enc("openid profile User.Read")}`;
const CHATGPT_GITHUB = `https://github.com/login/oauth/authorize?client_id=Iv1.abcdef&redirect_uri=${enc("https://chatgpt.com/connector/oauth")}&state=s3cret`;
const OTHER_GITHUB = `https://github.com/login/oauth/authorize?client_id=Iv1.zzz&redirect_uri=${enc("https://vercel.com/api/github/callback")}&state=x`;

describe("AI connector consent matching", () => {
  it("recognises ChatGPT asking for Google Drive on Google's consent page", () => {
    const match = matchConnectorConsent(CHATGPT_DRIVE);
    expect(match?.provider.id).toBe("google");
    expect(match?.app.id).toBe("chatgpt");
    expect(match?.source).toBe("google_drive");
    expect(match?.matchedBy).toBe("redirect_uri");
    expect(match?.redirectHost).toBe("chatgpt.com");
  });

  it("never touches a plain sign-in with Google or Microsoft (no data scope)", () => {
    expect(matchConnectorConsent(CHATGPT_SIGN_IN)).toBeNull();
    expect(matchConnectorConsent(CLAUDE_SIGN_IN)).toBeNull();
    expect(matchConnectorConsent(COPILOT_OUTLOOK_SIGN_IN)).toBeNull();
    expect(matchConnectorConsent("https://accounts.google.com/v3/signin/identifier?flowName=GlifWebSignIn")).toBeNull();
  });

  it("leaves other apps' OAuth alone (not an AI assistant of the catalogue)", () => {
    expect(matchConnectorConsent(ZOOM_DRIVE)).toBeNull();
    expect(matchConnectorConsent(OTHER_GITHUB)).toBeNull();
    // A look-alike host is not the AI vendor's.
    expect(matchConnectorConsent(googleAuthorize("https://chatgpt.com.evil.example/cb", "https://www.googleapis.com/auth/drive"))).toBeNull();
  });

  it("recognises Microsoft, GitHub and nested Google sign-in continue URLs", () => {
    const onedrive = matchConnectorConsent(CLAUDE_ONEDRIVE);
    expect([onedrive?.app.id, onedrive?.source]).toEqual(["claude", "onedrive_sharepoint"]);
    const github = matchConnectorConsent(CHATGPT_GITHUB);
    expect([github?.app.id, github?.source]).toEqual(["chatgpt", "github"]);
    const nested = matchConnectorConsent(`https://accounts.google.com/v3/signin/identifier?continue=${enc(CHATGPT_DRIVE)}&flowName=x`);
    expect([nested?.app.id, nested?.source]).toEqual(["chatgpt", "google_drive"]);
  });

  it("names every data source a consent asks for", () => {
    const both = matchConnectorConsent(googleAuthorize("https://chatgpt.com/cb", "https://www.googleapis.com/auth/drive.readonly https://www.googleapis.com/auth/gmail.readonly"));
    expect(both?.sources.sort()).toEqual(["gmail", "google_drive"]);
  });

  it("uses the connector UI signal only to name the AI app of an otherwise unknown consent", () => {
    const unknownRedirect = googleAuthorize("https://connectors.example-ai.net/cb", "https://www.googleapis.com/auth/drive");
    expect(matchConnectorConsent(unknownRedirect)).toBeNull();
    const match = matchConnectorConsent(unknownRedirect, BUILTIN_CONNECTOR_CATALOGUE, { uiSignalAppId: "claude" });
    expect([match?.app.id, match?.matchedBy]).toEqual(["claude", "connector_ui"]);
    // Still never a sign-in.
    expect(matchConnectorConsent(CLAUDE_SIGN_IN, BUILTIN_CONNECTOR_CATALOGUE, { uiSignalAppId: "claude" })).toBeNull();
  });

  it("matches a catalogued client id when the redirect_uri is not the AI vendor's", () => {
    const catalogue = resolveConnectorCatalogue({
      connector_catalogue_version: "2026.12.9",
      connector_catalogue: {
        providers: BUILTIN_CONNECTOR_CATALOGUE.providers,
        ai_apps: [{ id: "chatgpt", name: "ChatGPT", redirect_hosts: [], client_ids: ["1234-abc.apps.googleusercontent.com"] }],
      },
    });
    expect(catalogue.source).toBe("server");
    const match = matchConnectorConsent(googleAuthorize("https://other.example/cb", "https://www.googleapis.com/auth/drive"), catalogue);
    expect([match?.app.id, match?.matchedBy]).toEqual(["chatgpt", "client_id"]);
  });
});

describe("AI connector policy", () => {
  it("defaults to warn for every company data source", () => {
    const policy = normalizeAiConnectorPolicy(undefined);
    expect(policy).toEqual({ enabled: true, default_action: "warn", source_actions: {}, app_actions: {} });
    expect(connectorDecision(policy, "google_drive", "chatgpt")).toBe("warn");
  });

  it("decides by the AI app's rule, then the data source's, then the default", () => {
    const policy = normalizeAiConnectorPolicy({
      enabled: true,
      default_action: "allow",
      source_actions: { google_drive: "block", gmail: "warn", bogus: "block", slack: "nope" },
      app_actions: { gemini: { google_drive: "allow" }, "Bad App": { gmail: "block" } },
    });
    expect(policy.source_actions).toEqual({ google_drive: "block", gmail: "warn" });
    expect(Object.keys(policy.app_actions)).toEqual(["gemini"]);
    expect(connectorDecision(policy, "google_drive", "chatgpt")).toBe("block");
    expect(connectorDecision(policy, "google_drive", "gemini")).toBe("allow");
    expect(connectorDecision(policy, "github", "chatgpt")).toBe("allow");
    expect(connectorDecision({ ...policy, enabled: false }, "google_drive", "chatgpt")).toBe("allow");
  });

  it("takes the strictest decision over the data sources of one consent", () => {
    const match = matchConnectorConsent(googleAuthorize("https://chatgpt.com/cb", "https://www.googleapis.com/auth/drive https://mail.google.com/"))!;
    const policy = normalizeAiConnectorPolicy({ default_action: "allow", source_actions: { gmail: "block" } });
    expect(decideMatch(policy, match)).toEqual({ decision: "block", source: "gmail" });
  });
});

describe("AI connector telemetry", () => {
  it("keeps no query value of the consent URL (no state, code, challenge or hint)", () => {
    const clean = sanitizeConsentUrl(`${CHATGPT_DRIVE}&code=4%2F0AbCdEf&login_hint=jane%40acme.com#frag`);
    expect(clean).toBe(
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=&redirect_uri=&response_type=&scope=&state=&code_challenge=&code=&login_hint=",
    );
    for (const secret of ["SECRET-STATE", "CHALLENGE", "4%2F0AbCdEf", "jane", "chatgpt.com", "frag"]) expect(clean).not.toContain(secret);
    expect(sanitizeConsentUrl("javascript:alert(1)")).toBe("");
  });
});

describe("AI connector declarativeNetRequest rules", () => {
  // Chrome matches these case-sensitively (isUrlFilterCaseSensitive: true), with RE2.
  const re = (source: string) => new RegExp(source);

  it("stops an AI app's data consent and nothing else, with small RE2-compatible regexes", () => {
    const google = BUILTIN_CONNECTOR_CATALOGUE.providers.find((p) => p.id === "google")!;
    const chatgpt = BUILTIN_CONNECTOR_CATALOGUE.ai_apps.find((a) => a.id === "chatgpt")!;
    const drive = google.scope_sources!.find((s) => s.source === "google_drive")!;
    const regexes = connectorRuleRegexes(chatgpt, drive.markers);
    // One per redirect host, scope marker and order (RE2 must compile each within Chrome's 2 KB).
    expect(regexes.length).toBe(chatgpt.redirect_hosts.length * drive.markers.length * 2);
    for (const regex of regexes) {
      expect(regex).not.toMatch(/\(\?[=!<i]/);
      expect(regex.length).toBeLessThan(120);
    }
    const any = (url: string) => regexes.some((regex) => re(regex).test(url));
    expect(any(CHATGPT_DRIVE)).toBe(true);
    expect(any(`https://accounts.google.com/o/oauth2/auth?scope=${enc("https://www.googleapis.com/auth/drive")}&redirect_uri=${enc("https://chatgpt.com/cb")}`)).toBe(true);
    for (const url of [CHATGPT_SIGN_IN, CLAUDE_SIGN_IN, ZOOM_DRIVE, "https://accounts.google.com/ServiceLogin?continue=https://mail.google.com/"]) {
      expect(any(url)).toBe(false);
    }
    expect(any(googleAuthorize("https://chatgpt.com.evil.example/cb", "https://www.googleapis.com/auth/drive"))).toBe(false);
  });

  it("writes scope markers as they appear in a query string, either case for each word", () => {
    expect(scopeMarkerRegex("files.read")).toBe("[fF]iles\\.[rR]ead");
    expect(scopeMarkerRegex("auth/drive")).toBe("[aA]uth%2F[dD]rive");
    expect(re(scopeMarkerRegex("files.read")).test("Files.Read.All")).toBe(true);
  });

  it("builds rules for what the policy warns on or blocks, and none for allow", () => {
    const warnAll = buildConnectorRules(normalizeAiConnectorPolicy(undefined));
    expect(warnAll.length).toBeGreaterThan(20);
    expect(warnAll.every((rule) => rule.action.type === "block" && rule.priority === 2)).toBe(true);
    expect(warnAll[0].id).toBe(CONNECTOR_RULE_ID_BASE);
    expect(warnAll.every((rule) => (rule.condition.resourceTypes || []).join() === "main_frame" && rule.condition.isUrlFilterCaseSensitive === true)).toBe(true);
    // As Chrome does: the request host must be one of requestDomains (or a subdomain), then the regex must match.
    const inDomains = (url: string, domains: string[] = []) => {
      const host = new URL(url).hostname;
      return domains.some((domain) => host === domain || host.endsWith(`.${domain}`));
    };
    const matches = (url: string, rules = warnAll) =>
      rules.some((rule) => inDomains(url, rule.condition.requestDomains) && re(String(rule.condition.regexFilter)).test(url));
    expect(warnAll.every((rule) => (rule.condition.requestDomains || []).length > 0)).toBe(true);
    expect(matches(CHATGPT_DRIVE)).toBe(true);
    expect(matches(CLAUDE_ONEDRIVE)).toBe(true);
    expect(matches(CHATGPT_GITHUB)).toBe(true);
    expect([CHATGPT_SIGN_IN, CLAUDE_SIGN_IN, OTHER_GITHUB, ZOOM_DRIVE].map((url) => matches(url))).toEqual([false, false, false, false]);

    const onlyGmail = buildConnectorRules(normalizeAiConnectorPolicy({ default_action: "allow", source_actions: { gmail: "block" } }));
    expect(matches(CHATGPT_DRIVE, onlyGmail)).toBe(false);
    expect(matches(googleAuthorize("https://chatgpt.com/cb", "https://www.googleapis.com/auth/gmail.readonly"), onlyGmail)).toBe(true);
    expect(buildConnectorRules(normalizeAiConnectorPolicy({ enabled: false }))).toEqual([]);
    expect(buildConnectorRules(normalizeAiConnectorPolicy({ default_action: "allow" }))).toEqual([]);
  });

  it("lets one tab through after Continue, with a session allow rule above the block rules", () => {
    const google = BUILTIN_CONNECTOR_CATALOGUE.providers[0];
    expect(continueAllowRule(12500, 7, google)).toEqual({
      id: 12500,
      priority: 100,
      action: { type: "allow" },
      condition: { tabIds: [7], requestDomains: ["accounts.google.com"], resourceTypes: ["main_frame"] },
    });
  });

  it("points the tab at blocked.html with a reason, the data source and the AI app", () => {
    expect(connectorPageUrl({ source: "google_drive", appId: "chatgpt", mode: "block" })).toBe(
      "blocked.html?reason=ai_connector&source=google_drive&app=chatgpt",
    );
    expect(connectorPageUrl({ source: "gmail", appId: "claude", mode: "warn", token: "ab" })).toBe(
      "blocked.html?reason=ai_connector&source=gmail&app=claude&mode=warn&token=ab",
    );
  });
});

describe("connector catalogue", () => {
  it("falls back to the built-in entry for an invalid synced one", () => {
    const catalogue = resolveConnectorCatalogue({
      connector_catalogue_version: "2026.12.2",
      connector_catalogue: {
        providers: [{ ...BUILTIN_CONNECTOR_CATALOGUE.providers[0], hosts: ["https://bad"] }, { id: "x", name: "X", hosts: ["a.example"], authorize_paths: ["/auth"], source: "nope" }],
        ai_apps: [{ id: "chatgpt", name: "ChatGPT", redirect_hosts: [], client_ids: [] }],
      },
    });
    expect(catalogue.providers.map((p) => p.id)).toEqual(["google"]);
    expect(catalogue.providers[0].hosts).toEqual(["accounts.google.com"]);
    expect(catalogue.ai_apps.map((a) => a.id)).toEqual(["chatgpt"]);
    expect(catalogue.fallbacks).toEqual(["provider:google", "provider:x", "ai_app:chatgpt"]);
    expect(resolveConnectorCatalogue({ connector_catalogue_version: "bad version!", connector_catalogue: {} }).source).toBe("builtin");
  });
});
