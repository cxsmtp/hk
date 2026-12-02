// The catalogue as it arrives: in the policy sync (signed in) or from the server's public catalogue (no sign-in, the
// address from the managed policy, the person's saved setting or the downloaded package).
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  catalogueFromPayload,
  getCachedCatalogue,
  getCachedPolicy,
  getSettings,
  PUBLIC_CATALOGUE_PATH,
  refreshPublicCatalogue,
  resetBundledServerConfigForTests,
  STORAGE_KEYS,
} from "../policy-sync";
import builtinSites from "./site-profiles.default.json";
import builtinDetection from "./detection-patterns.default.json";

function createStorage(initial: Record<string, unknown> = {}) {
  const store = new Map<string, unknown>(Object.entries(initial));
  return {
    store,
    get: vi.fn(async (keys?: string | string[]) => {
      if (!keys) return Object.fromEntries(store.entries());
      const list = Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(list.map((key) => [key, store.get(key)]));
    }),
    set: vi.fn(async (values: Record<string, unknown>) => {
      for (const [key, value] of Object.entries(values)) store.set(key, value);
    }),
    remove: vi.fn(async (keys: string | string[]) => {
      for (const key of Array.isArray(keys) ? keys : [keys]) store.delete(key);
    }),
  };
}

function stubChrome(local = createStorage(), managed: Record<string, unknown> = {}) {
  vi.stubGlobal("chrome", {
    storage: { local, session: createStorage(), managed: { get: vi.fn(async () => managed) } },
    runtime: { getURL: (path: string) => `chrome-extension://hawk/${path}` },
  });
  return local;
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

const PUBLIC = {
  site_profiles_version: builtinSites.version,
  site_profiles: builtinSites.profiles,
  detection_patterns_version: builtinDetection.version,
  detection_patterns: builtinDetection,
};

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  resetBundledServerConfigForTests();
});

describe("where the server address comes from", () => {
  it("names the source of the address", async () => {
    stubChrome(createStorage(), { api_base_url: "https://hawk.corp/api" });
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 404 })));
    expect(await getSettings()).toMatchObject({ backendUrl: "https://hawk.corp/api", backendUrlSource: "managed" });

    resetBundledServerConfigForTests();
    stubChrome(createStorage({ [STORAGE_KEYS.backendUrl]: "http://localhost:3080/api" }));
    expect((await getSettings()).backendUrlSource).toBe("saved");

    resetBundledServerConfigForTests();
    stubChrome();
    vi.stubGlobal("fetch", vi.fn(async () => json({ backendUrl: "https://hawk.example.com/api" })));
    expect(await getSettings()).toMatchObject({ backendUrl: "https://hawk.example.com/api", backendUrlSource: "package" });

    resetBundledServerConfigForTests();
    stubChrome();
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 404 })));
    expect((await getSettings()).backendUrlSource).toBe("default");
  });
});

describe("the public catalogue", () => {
  it("is fetched from the downloaded package's address without a sign-in", async () => {
    const local = stubChrome();
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("hawk-server.json")) return json({ backendUrl: "https://hawk.example.com/api" });
      if (url === `https://hawk.example.com/api${PUBLIC_CATALOGUE_PATH}`) {
        expect(init?.credentials).toBe("omit");
        expect(new Headers(init?.headers).has("Authorization")).toBe(false);
        return json(PUBLIC);
      }
      throw new Error(`unexpected ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    const catalogue = await refreshPublicCatalogue();
    expect(catalogue).toMatchObject({ source: "public", site_profiles_version: builtinSites.version });
    expect((local.store.get(STORAGE_KEYS.catalogueCache) as Record<string, unknown>).site_profiles_version).toBe(builtinSites.version);
  });

  it("is never fetched from the built-in localhost default", async () => {
    stubChrome();
    const fetchMock = vi.fn(async (url: string) => (url.endsWith("hawk-server.json") ? new Response("", { status: 404 }) : json(PUBLIC)));
    vi.stubGlobal("fetch", fetchMock);
    expect(await refreshPublicCatalogue()).toBeNull();
    expect(fetchMock.mock.calls.map((call) => call[0])).toEqual(["chrome-extension://hawk/hawk-server.json"]);
  });

  it("does not replace the signed-in policy sync's catalogue", async () => {
    const policyCatalogue = { ...PUBLIC, site_profiles_version: "tenant.1", source: "policy" };
    const local = stubChrome(createStorage({
      [STORAGE_KEYS.backendUrl]: "https://hawk.example.com/api",
      [STORAGE_KEYS.tenantId]: "t1",
      [STORAGE_KEYS.catalogueCache]: policyCatalogue,
    }));
    (globalThis as any).chrome.storage.session = createStorage({ [STORAGE_KEYS.refreshToken]: "a.b.c" });
    vi.stubGlobal("fetch", vi.fn(async () => json(PUBLIC)));
    await refreshPublicCatalogue();
    expect((local.store.get(STORAGE_KEYS.catalogueCache) as Record<string, unknown>).site_profiles_version).toBe("tenant.1");
    expect((await getCachedCatalogue())?.source).toBe("policy");
  });

  it("keeps only the catalogue fields, and nothing oversized", () => {
    expect(catalogueFromPayload({ tenant_id: "t1" }, "policy")).toBeNull();
    expect(catalogueFromPayload(null, "policy")).toBeNull();
    const kept = catalogueFromPayload({ ...PUBLIC, tenant_id: "t1", approved_domains: ["x"] }, "policy")!;
    expect(Object.keys(kept).sort()).toEqual([
      "detection_patterns",
      "detection_patterns_version",
      "fetched_at",
      "site_profiles",
      "site_profiles_version",
      "source",
    ]);
    const huge = { site_profiles_version: "v", site_profiles: [{ name: "x".repeat(600_000) }] };
    expect(catalogueFromPayload(huge, "public")).toBeNull();
  });
});

describe("tenant patterns and keywords from the policy", () => {
  it("are limited when the policy is read", async () => {
    stubChrome(createStorage({
      [STORAGE_KEYS.cachedPolicy]: {
        tenant_id: "t1",
        platform_mode: "enforce",
        policy_version: "pv1",
        interaction_rules: {
          sensitive_patterns: ["(?i)project\\s+falcon", "(a+)+$", "(unclosed", "x*"],
          blocked_keywords: ["  Falcon ", "", 5, "y".repeat(500)],
          high_risk_terms: ["jailbreak", "JAILBREAK"],
        },
      },
    }));
    const policy = await getCachedPolicy();
    expect(policy?.interaction_rules.sensitive_patterns).toEqual(["(?i)project\\s+falcon"]);
    expect(policy?.interaction_rules.blocked_keywords).toEqual(["Falcon"]);
    expect(policy?.interaction_rules.high_risk_terms).toEqual(["jailbreak"]);
  });
});
