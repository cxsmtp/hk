import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { readCrx3, readZip } from "./crx3.mjs";
import { isChromeVersion, releaseManifest, releaseVersion } from "./package-release.mjs";

const extensionRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function packageRelease(outDir, extra = []) {
  return execFileSync("node", ["scripts/package-release.mjs", "--out", outDir, ...extra], {
    cwd: extensionRoot,
    encoding: "utf8",
    env: { ...process.env, HAWK_EXTENSION_SIGNING_KEY_FILE: "", HAWK_EXTENSION_EXPECTED_ID: "" },
  });
}

describe("extension release package", () => {
  it("without a key: the unpacked package only, with the managed-storage schema and no update_url", () => {
    const outDir = mkdtempSync(path.join(os.tmpdir(), "hawk-extension-release-"));
    try {
      packageRelease(outDir, ["--key", path.join(outDir, "no-such-key.pem")]);
      const release = JSON.parse(readFileSync(path.join(outDir, "release.json"), "utf8"));
      expect(release.signed).toBe(false);
      expect(release.extension_id).toBeNull();
      expect(release.crx).toBeNull();
      expect(existsSync(path.join(outDir, "hawk-ai-extension.crx"))).toBe(false);
      const manifest = JSON.parse(readFileSync(path.join(outDir, "package", "manifest.json"), "utf8"));
      // The product's version, so each release is newer than the one installed and browsers update to it.
      const productVersion = readFileSync(path.join(extensionRoot, "..", "VERSION"), "utf8").trim();
      expect(manifest.version).toBe(productVersion);
      expect(release.version).toBe(productVersion);
      expect(manifest.update_url).toBeUndefined();
      expect(manifest.key).toBeUndefined();
      expect(manifest.storage.managed_schema).toBe("managed_schema.json");
      const schema = JSON.parse(readFileSync(path.join(outDir, "package", "managed_schema.json"), "utf8"));
      expect(Object.keys(schema.properties)).toEqual(expect.arrayContaining(["api_base_url", "enterprise_managed", "policy_locked"]));
      expect(release.files).toContain("dist/service-worker.js");
      expect(release.files.some((name) => name.endsWith(".map") || name.startsWith("src/"))).toBe(false);

      // Chrome refuses a package whose web_accessible_resources match has a path ("Invalid match pattern"): 0.3.44's
      // "https://huggingface.co/chat*" there stopped every install, forced or unpacked. The packaging check catches it.
      const matches = manifest.web_accessible_resources.flatMap((entry) => entry.matches);
      expect(matches.length).toBeGreaterThan(0);
      for (const pattern of matches) expect(pattern).toMatch(/^[a-z*]+:\/\/[^/]+\/\*$/);
      const validate = () => execFileSync("node", ["scripts/validate-pilot-package.mjs", path.join(outDir, "package")], {
        cwd: extensionRoot, encoding: "utf8", stdio: "pipe",
      });
      expect(validate()).toMatch(/validation ok/);
      manifest.web_accessible_resources[0].matches.push("https://huggingface.co/chat*");
      writeFileSync(path.join(outDir, "package", "manifest.json"), JSON.stringify(manifest));
      expect(validate).toThrow(/huggingface\.co\/chat\*/);
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  });

  it("with a key: a CRX3 that verifies, holds exactly the package, and whose ID is checked", () => {
    const outDir = mkdtempSync(path.join(os.tmpdir(), "hawk-extension-release-"));
    const keyDir = mkdtempSync(path.join(os.tmpdir(), "hawk-extension-key-"));
    try {
      const { privateKey } = generateKeyPairSync("rsa", {
        modulusLength: 2048,
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
      });
      const keyFile = path.join(keyDir, "signing.pem");
      writeFileSync(keyFile, privateKey, { mode: 0o600 });
      packageRelease(outDir, ["--key", keyFile]);
      const release = JSON.parse(readFileSync(path.join(outDir, "release.json"), "utf8"));
      expect(release.signed).toBe(true);
      expect(release.extension_id).toMatch(/^[a-p]{32}$/);
      const crx = readFileSync(path.join(outDir, release.crx.file));
      expect(crx.length).toBe(release.crx.size);
      const read = readCrx3(crx);
      expect(read.extensionId).toBe(release.extension_id);
      expect(read.publicKeyDer.toString("base64")).toBe(release.public_key);
      const names = readZip(read.zip).map((entry) => entry.name);
      expect(names).toEqual([...release.files].sort());
      // Nothing secret in what is shipped.
      const shipped = readFileSync(path.join(outDir, "release.json"), "utf8");
      expect(shipped).not.toMatch(/PRIVATE KEY/);

      // A different expected ID fails the build rather than ship a package that would not update.
      expect(() => packageRelease(outDir, ["--key", keyFile, "--expect-id", "a".repeat(32)])).toThrow();
    } finally {
      rmSync(outDir, { recursive: true, force: true });
      rmSync(keyDir, { recursive: true, force: true });
    }
  }, 120_000);
});

describe("the version the package carries", () => {
  it("is the product's VERSION (manifest.json's stayed 0.1.9, so no browser ever updated), or --version", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "hawk-extension-version-"));
    try {
      const versionFile = path.join(dir, "VERSION");
      writeFileSync(versionFile, "0.3.45\n");
      expect(releaseVersion({ version: "0.1.9" }, "", versionFile)).toBe("0.3.45");
      expect(releaseVersion({ version: "0.1.9" }, "0.3.46", versionFile)).toBe("0.3.46");
      expect(releaseVersion({ version: "0.1.9" }, "", path.join(dir, "missing"))).toBe("0.1.9");
      writeFileSync(versionFile, "HK-00.03.45\n");
      expect(() => releaseVersion({ version: "0.1.9" }, "", versionFile)).toThrow(/not a version Chrome accepts/);
      expect(releaseManifest({ version: "0.1.9", update_url: "https://x" }, "0.3.45")).toMatchObject({ version: "0.3.45" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    for (const good of ["0.3.45", "1", "1.2.3.4", "65535.0"]) expect(isChromeVersion(good)).toBe(true);
    for (const bad of ["", "0.3.045", "1.2.3.4.5", "65536", "0.3.45-rc1", "v1"]) expect(isChromeVersion(bad)).toBe(false);
  });
});
