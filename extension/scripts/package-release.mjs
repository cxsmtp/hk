// The browser extension as the API image ships it (infra/Dockerfile.api, stage "extension"; .github/workflows/release.yml):
//
//   node scripts/package-release.mjs --out <dir> [--key <private-key.pem>] [--expect-id <extension id>]
//
// writes <dir>/package/ (the unpacked extension: manifest, pages, rules, the minified bundles, build-info.json and the
// managed-storage schema), and, when a signing key is given, <dir>/hawk-ai-extension.crx, a CRX3 package signed with it
// (scripts/crx3.mjs). <dir>/release.json says what is there: the version, the build hash, and when signed the extension
// ID, its public key and the .crx's size and SHA-256. Nothing secret is written: the private key is only read.
//
// No key (forks, pull requests, local builds) is not an error: the API then offers the unpacked .zip only
// (apps/api/app/api/routers/downloads.py).
//
// Where the extension updates from. One .crx is shared by every customer, so the manifest carries no update_url (one
// already in manifest.json is taken out here): each server's own update feed is given by the browser policy that
// installs it, ExtensionSettings {"<id>": {"update_url": "<server>/api/downloads/extension-updates.xml",
// "override_update_url": true}} (with the ExtensionInstallForcelist entry "<id>;<that URL>"). The API writes those
// values for its own address at GET /downloads/chrome-policy.
//
// Version. Chrome installs an update only when the feed offers a higher version than the one installed, so the package
// carries the product's version (the repository's VERSION, e.g. 0.3.45; --version overrides it), not manifest.json's
// own: that stayed 0.1.9 from release to release, and no managed browser ever updated.
//
// Managed storage. Chrome hands an extension its policy (chrome.storage.managed, read in src/policy-sync.ts) only when
// the manifest declares a schema: storage.managed_schema is added here, listing the keys src/policy-sync.ts reads.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createZip, packCrx3, readCrx3, readZip } from "./crx3.mjs";

const extensionRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CRX_NAME = "hawk-ai-extension.crx";
const SCHEMA_NAME = "managed_schema.json";

/** The keys src/policy-sync.ts and src/device-enrollment.ts read from chrome.storage.managed, as a Chrome policy schema
 * (managed_schema.json, declared in the source manifest too, so Load unpacked gets the same managed settings). */
export const MANAGED_SCHEMA = JSON.parse(readFileSync(path.join(extensionRoot, SCHEMA_NAME), "utf8"));

function option(name) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? String(process.argv[index + 1] || "") : "";
}

function walkFiles(root, predicate = () => true) {
  if (!existsSync(root)) return [];
  const files = [];
  for (const entry of readdirSync(root).sort()) {
    if (entry === "node_modules" || entry === "dist" || entry.startsWith("._") || entry === ".DS_Store") continue;
    const fullPath = path.join(root, entry);
    const stat = statSync(fullPath);
    if (stat.isDirectory()) files.push(...walkFiles(fullPath, predicate));
    else if (predicate(fullPath)) files.push(fullPath);
  }
  return files;
}

/** The same build hash as scripts/package-pilot-extension.mjs: what the sources are, not when they were built. */
function computeBuildHash() {
  const hash = createHash("sha256");
  const files = [
    path.join(extensionRoot, "manifest.json"),
    path.join(extensionRoot, "options.html"),
    path.join(extensionRoot, "blocked.html"),
    path.join(extensionRoot, "build.mjs"),
    path.join(extensionRoot, "package.json"),
    ...walkFiles(path.join(extensionRoot, "src"), (filePath) => /\.(ts|tsx|js|mjs|json|css|html)$/.test(filePath)),
    ...walkFiles(path.join(extensionRoot, "rules"), (filePath) => /\.json$/.test(filePath)),
    ...walkFiles(path.join(extensionRoot, "icons"), (filePath) => /\.png$/.test(filePath)),
  ];
  for (const filePath of files.sort()) {
    hash.update(path.relative(extensionRoot, filePath));
    hash.update("\0");
    hash.update(readFileSync(filePath));
    hash.update("\0");
  }
  return hash.digest("hex").slice(0, 16);
}

function run(command, args, env = process.env) {
  const result = spawnSync(command, args, { cwd: extensionRoot, env, stdio: ["ignore", "inherit", "inherit"] });
  if (result.status !== 0) throw new Error(`${command} ${args.join(" ")} failed with status ${result.status}`);
}

const VERSION_FILE = path.join(extensionRoot, "..", "VERSION");

/** A version Chrome accepts: one to four dot-separated integers, 0 to 65535, without leading zeros. */
export function isChromeVersion(value) {
  const parts = String(value || "").split(".");
  return parts.length >= 1 && parts.length <= 4
    && parts.every((part) => /^(0|[1-9]\d{0,4})$/.test(part) && Number(part) <= 65535);
}

/** The version the package carries (see the top of this file): --version, else VERSION, else manifest.json's. */
export function releaseVersion(manifest, override = option("version"), versionFile = VERSION_FILE) {
  const wanted = String(override || "").trim()
    || (existsSync(versionFile) ? readFileSync(versionFile, "utf8").trim() : "")
    || String(manifest.version || "");
  if (!isChromeVersion(wanted)) throw new Error(`"${wanted}" is not a version Chrome accepts (1 to 4 numbers, e.g. 0.3.45).`);
  return wanted;
}

/** The manifest as packaged: no update_url and no key (see the top of this file), the managed-storage schema declared,
 * and the release's version. */
export function releaseManifest(manifest, version = manifest.version) {
  const out = { ...manifest, version };
  delete out.update_url;
  delete out.key;
  out.storage = { ...(manifest.storage || {}), managed_schema: SCHEMA_NAME };
  return out;
}

/** The runtime files of the extension, as {name: Buffer}, from the sources and the minified build in dist/. */
function runtimeFiles(buildHash, distDir) {
  const source = JSON.parse(readFileSync(path.join(extensionRoot, "manifest.json"), "utf8"));
  const manifest = releaseManifest(source, releaseVersion(source));
  const files = {
    "manifest.json": Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`),
    [SCHEMA_NAME]: Buffer.from(`${JSON.stringify(MANAGED_SCHEMA, null, 2)}\n`),
    "options.html": readFileSync(path.join(extensionRoot, "options.html")),
    "blocked.html": readFileSync(path.join(extensionRoot, "blocked.html")),
    "build-info.json": Buffer.from(`${JSON.stringify({
      name: manifest.name,
      version: String(manifest.version || "0.0.0"),
      build_hash: buildHash,
      source_maps_included: false,
      dev_files_included: false,
    }, null, 2)}\n`),
  };
  for (const filePath of walkFiles(path.join(extensionRoot, "icons"), (p) => p.endsWith(".png"))) {
    files[path.relative(extensionRoot, filePath).split(path.sep).join("/")] = readFileSync(filePath);
  }
  for (const filePath of walkFiles(path.join(extensionRoot, "rules"), (p) => p.endsWith(".json"))) {
    files[path.relative(extensionRoot, filePath).split(path.sep).join("/")] = readFileSync(filePath);
  }
  for (const fileName of readdirSync(distDir).sort()) {
    if (fileName.endsWith(".js")) files[`dist/${fileName}`] = readFileSync(path.join(distDir, fileName));
  }
  return { manifest, files };
}

function readSigningKey(keyFile) {
  if (!keyFile || !existsSync(keyFile)) return "";
  const text = readFileSync(keyFile, "utf8").trim();
  return text ? `${text}\n` : "";
}

export function main() {
  const outDir = path.resolve(option("out") || path.join(extensionRoot, "release"));
  const keyFile = option("key") || String(process.env.HAWK_EXTENSION_SIGNING_KEY_FILE || "");
  const expectedId = (option("expect-id") || String(process.env.HAWK_EXTENSION_EXPECTED_ID || "")).trim();
  const buildHash = computeBuildHash();

  const buildDir = mkdtempSync(path.join(os.tmpdir(), "hawk-extension-build-"));
  let built;
  try {
    run("node", ["build.mjs", "--pilot"], { ...process.env, HAWK_EXTENSION_BUILD_HASH: buildHash, HAWK_EXTENSION_OUT_DIR: buildDir });
    built = runtimeFiles(buildHash, buildDir);
  } finally {
    rmSync(buildDir, { recursive: true, force: true });
  }
  const { manifest, files } = built;

  rmSync(outDir, { recursive: true, force: true });
  const packageDir = path.join(outDir, "package");
  for (const [name, data] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(packageDir, name)), { recursive: true });
    writeFileSync(path.join(packageDir, name), data);
  }
  run("node", ["scripts/validate-pilot-package.mjs", packageDir]);

  const release = {
    name: String(manifest.name || "Hawk AI"),
    version: String(manifest.version || "0.0.0"),
    build_hash: buildHash,
    package_dir: "package",
    files: Object.keys(files).sort(),
    signed: false,
    extension_id: null,
    public_key: null,
    crx: null,
  };

  const privateKeyPem = readSigningKey(keyFile);
  if (privateKeyPem) {
    const zip = createZip(Object.entries(files).map(([name, data]) => ({ name, data })));
    const { crx, extensionId, publicKeyDer } = packCrx3(zip, privateKeyPem);
    if (expectedId && expectedId !== extensionId) {
      throw new Error(`The signing key makes extension ID ${extensionId}, not the expected ${expectedId}.`);
    }
    // Read back as Chrome would before shipping it: the signature verifies and the files are the ones packaged.
    const check = readCrx3(crx);
    const unpacked = Object.fromEntries(readZip(check.zip).map((entry) => [entry.name, entry.data]));
    if (check.extensionId !== extensionId || Object.keys(unpacked).length !== Object.keys(files).length
      || Object.entries(files).some(([name, data]) => !unpacked[name]?.equals(data))) {
      throw new Error("The CRX package does not read back as written.");
    }
    writeFileSync(path.join(outDir, CRX_NAME), crx);
    Object.assign(release, {
      signed: true,
      extension_id: extensionId,
      public_key: publicKeyDer.toString("base64"),
      crx: { file: CRX_NAME, size: crx.length, sha256: createHash("sha256").update(crx).digest("hex") },
    });
  } else if (expectedId) {
    throw new Error(`An extension ID (${expectedId}) is expected but no signing key was given.`);
  }

  writeFileSync(path.join(outDir, "release.json"), `${JSON.stringify(release, null, 2)}\n`);
  console.log(JSON.stringify({ out_dir: outDir, version: release.version, build_hash: buildHash, signed: release.signed, extension_id: release.extension_id }, null, 2));
  return release;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    console.error(`extension release packaging failed: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
