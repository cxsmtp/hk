import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

// The manifest as Chrome reads it, checked on every pull request (the release packaging check, validate-pilot-package,
// only runs once a release is built). From 0.3.39 to 0.3.45 web_accessible_resources held path patterns such as
// "https://huggingface.co/chat*", Chrome refused the whole package ("Invalid match pattern") and nothing installed.

type Manifest = {
  manifest_version: number;
  version: string;
  web_accessible_resources?: { matches?: string[] }[];
  content_scripts?: { matches?: string[]; exclude_matches?: string[] }[];
  host_permissions?: string[];
  optional_host_permissions?: string[];
};

const manifest = JSON.parse(readFileSync(path.resolve(__dirname, "..", "manifest.json"), "utf8")) as Manifest;

// Chrome's match pattern: <scheme>://<host><path>, host "*", "*.name" or a name without wildcards elsewhere.
const MATCH_PATTERN = /^(\*|https?|wss?|file|ftp):\/\/(\*|\*\.[^/*]+|[^/*]+)(\/.*)$/;

function invalid(patterns: string[] | undefined): string[] {
  return (patterns ?? []).filter((pattern) => pattern !== "<all_urls>" && !MATCH_PATTERN.test(pattern));
}

describe("manifest.json as Chrome reads it", () => {
  it("is Manifest V3 with a version Chrome accepts", () => {
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.version).toMatch(/^\d{1,5}(\.\d{1,5}){0,3}$/);
  });

  it("lists web-accessible resources by origin only", () => {
    const bad = (manifest.web_accessible_resources ?? []).flatMap((entry) =>
      (entry.matches ?? []).filter((pattern) => pattern !== "<all_urls>" && !/^(\*|https?|wss?|file|ftp):\/\/[^/]*\/\*$/.test(pattern)),
    );
    expect(bad).toEqual([]);
  });

  it("uses valid match patterns everywhere else", () => {
    const scripts = (manifest.content_scripts ?? []).flatMap((entry) => [...invalid(entry.matches), ...invalid(entry.exclude_matches)]);
    expect(scripts).toEqual([]);
    expect(invalid(manifest.host_permissions)).toEqual([]);
    expect(invalid(manifest.optional_host_permissions)).toEqual([]);
  });

  it("refuses the path pattern that broke installs", () => {
    expect(/^(\*|https?|wss?|file|ftp):\/\/[^/]*\/\*$/.test("https://huggingface.co/chat*")).toBe(false);
    expect(/^(\*|https?|wss?|file|ftp):\/\/[^/]*\/\*$/.test("https://huggingface.co/*")).toBe(true);
  });

  it("holds host permission for every site its content script runs on, so an update can re-inject it", () => {
    // chrome.scripting.executeScript needs host permission; a content script's own match is not enough. Without it,
    // the tabs open across an update kept the old, cut-off content script (reinject-content-scripts.ts).
    const granted = new Set(manifest.host_permissions ?? []);
    const missing = (manifest.content_scripts ?? [])
      .flatMap((entry) => entry.matches ?? [])
      .map((match) => `${match.match(/^(https?:\/\/[^/]+)\//)?.[1] ?? match}/*`)
      .filter((origin) => !granted.has(origin));
    expect([...new Set(missing)]).toEqual([]);
  });
});
