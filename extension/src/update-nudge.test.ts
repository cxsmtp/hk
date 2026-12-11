import { afterEach, describe, expect, it, vi } from "vitest";

import { isNewerVersion, LAST_UPDATE_REQUEST_KEY, maybeRequestExtensionUpdate, UPDATE_REQUEST_INTERVAL_MS } from "./update-nudge";

function stub(installed: string, stored: Record<string, unknown> = {}) {
  const store = { ...stored };
  const requestUpdateCheck = vi.fn(async () => ({ status: "update_available", version: "9.9.9" }));
  vi.stubGlobal("chrome", {
    runtime: { getManifest: () => ({ version: installed }), requestUpdateCheck },
    storage: { local: { get: async (key: string) => ({ [key]: store[key] }), set: async (values: Record<string, unknown>) => Object.assign(store, values) } },
  });
  return { requestUpdateCheck, store };
}

afterEach(() => vi.unstubAllGlobals());

describe("asking Chrome for the server's newer extension", () => {
  it("compares versions numerically", () => {
    expect(isNewerVersion("0.3.50", "0.3.49")).toBe(true);
    expect(isNewerVersion("0.3.100", "0.3.99")).toBe(true);
    expect(isNewerVersion("0.4", "0.3.99")).toBe(true);
    expect(isNewerVersion("0.3.49", "0.3.49")).toBe(false);
    expect(isNewerVersion("0.3.48", "0.3.49")).toBe(false);
    expect(isNewerVersion("0.3.50-beta", "0.3.49")).toBe(false);
  });

  it("asks once when the server offers a newer version, then waits an hour", async () => {
    const now = 1_800_000_000_000;
    const { requestUpdateCheck, store } = stub("0.3.49");
    expect(await maybeRequestExtensionUpdate("0.3.50", now)).toBe("requested");
    expect(requestUpdateCheck).toHaveBeenCalledTimes(1);
    expect(store[LAST_UPDATE_REQUEST_KEY]).toBe(now);
    expect(await maybeRequestExtensionUpdate("0.3.50", now + 60_000)).toBe("throttled");
    expect(await maybeRequestExtensionUpdate("0.3.50", now + UPDATE_REQUEST_INTERVAL_MS + 1)).toBe("requested");
    expect(requestUpdateCheck).toHaveBeenCalledTimes(2);
  });

  it("does nothing when current, newer, or told nothing", async () => {
    const { requestUpdateCheck } = stub("0.3.50");
    expect(await maybeRequestExtensionUpdate("0.3.50")).toBe("current");
    expect(await maybeRequestExtensionUpdate("0.3.49")).toBe("current");
    expect(await maybeRequestExtensionUpdate(null)).toBe("none");
    expect(await maybeRequestExtensionUpdate(undefined)).toBe("none");
    expect(requestUpdateCheck).not.toHaveBeenCalled();
  });
});
