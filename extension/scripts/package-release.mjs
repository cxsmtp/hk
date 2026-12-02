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
// Managed storage. Chrome hands an extension its policy (chrome.storage.managed, read in src/policy-sync.ts) only when
// the manifest declares a schema: storage.managed_schema is added here, listing the keys src/policy-sync.ts reads.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createZip, packCrx3, readCrx3, readZip } from "./crx3.mjs";

const extensionRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CRX_NAME = "hawk-ai-extension.crx";
const SCHEMA_NAME = "managed_schema.json";

/** The keys src/policy-sync.ts reads from chrome.storage.managed (getSettings), as a Chrome policy schema. */
export const MANAGED_SCHEMA = {
  type: "object",
  properties: {
    api_base_url: { title: "Hawk AI server", description: "The address of the Hawk AI API, e.g. https://hawk.example.com/api.", type: "string" },
    backendUrl: { title: "Hawk AI server (alias)", description: "Same as api_base_url.", type: "string" },
    tenant_id: { title: "Workspace ID", description: "Optional: the workspace the extension signs in to.", type: "string" },
    enterprise_managed: { title: "Managed by the organisation", type: "boolean" },
    policy_locked: { title: "Settings locked", description: "People cannot change the server in the extension's options.", type: "boolean" },
    browser: { title: "Browser", type: "string", enum: ["chrome", "edge", "brave"] },
    browser_profile: { title: "Browser profile", type: "string" },
    hostname: { title: "Device name", type: "string" },
    device_type: { title: "Device type", type: "string", enum: ["laptop", "desktop", "vm"] },
    os_version: { title: "Operating system version", type: "string" },
  },
};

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

/** The manifest as packaged: no update_url and no key (see the top of this file), the managed-storage schema declared. */
export function releaseManifest(manifest) {
  const out = { ...manifest };
  delete out.update_url;
  delete out.key;
  out.storage = { ...(manifest.storage || {}), managed_schema: SCHEMA_NAME };
  return out;
}

/** The runtime files of the extension, as {name: Buffer}, from the sources and the minified build in dist/. */
function runtimeFiles(buildHash) {
  const manifest = JSON.parse(readFileSync(path.join(extensionRoot, "manifest.json"), "utf8"));
  const files = {
    "manifest.json": Buffer.from(`${JSON.stringify(releaseManifest(manifest), null, 2)}\n`),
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
  for (const filePath of walkFiles(path.join(extensionRoot, "rules"), (p) => p.endsWith(".json"))) {
    files[path.relative(extensionRoot, filePath).split(path.sep).join("/")] = readFileSync(filePath);
  }
  const distDir = path.join(extensionRoot, "dist");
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

  rmSync(path.join(extensionRoot, "dist"), { recursive: true, force: true });
  run("node", ["build.mjs", "--pilot"], { ...process.env, HAWK_EXTENSION_BUILD_HASH: buildHash });
  const { manifest, files } = runtimeFiles(buildHash);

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
