#!/usr/bin/env node
// The MCP proxy as one file, for people without this repository: Claude Desktop or Cursor start it with `node`.
//
//   node scripts/build-bundle.mjs --out DIR
//
// Writes DIR/hawk-mcp-proxy.mjs (bin/hawk-mcp-proxy.mjs and src/, bundled by esbuild for Node 18+; it has no
// dependencies, and at run time it talks only to Hawk's API and to the MCP server it starts) and DIR/release.json
// (version, size, SHA-256). Hawk's API serves both from its downloads (GET /downloads/hawk-mcp-proxy.mjs;
// apps/api/app/services/mcp_proxy_downloads.py); the API image builds them in its "mcp-proxy" stage
// (infra/Dockerfile.api).
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const BUNDLE_NAME = "hawk-mcp-proxy.mjs";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export async function buildBundle({ out, esbuild } = {}) {
  if (!out) throw new Error("--out DIR is required");
  const { build } = esbuild || await import("esbuild");
  const pkg = JSON.parse(await readFile(path.join(ROOT, "package.json"), "utf8"));
  const version = String(pkg.version || "0.0.0");
  await mkdir(out, { recursive: true });
  const target = path.join(out, BUNDLE_NAME);
  await build({
    entryPoints: [path.join(ROOT, "bin", "hawk-mcp-proxy.mjs")],
    outfile: target,
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node18",
    minify: false,
    legalComments: "none",
    // The entry point's own "#!/usr/bin/env node" line is kept by esbuild.
    banner: { js: `// Hawk MCP proxy ${version} (packages/hawk-mcp-proxy, bundled). Run: node hawk-mcp-proxy.mjs --help` },
    define: { __HAWK_MCP_PROXY_VERSION__: JSON.stringify(version) },
    logLevel: "warning",
  });
  const body = await readFile(target);
  const release = {
    name: BUNDLE_NAME,
    version,
    size: body.length,
    sha256: createHash("sha256").update(body).digest("hex"),
    node: ">=18",
  };
  await writeFile(path.join(out, "release.json"), `${JSON.stringify(release, null, 2)}\n`);
  return release;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const index = process.argv.indexOf("--out");
  const out = index > 0 ? process.argv[index + 1] : "";
  buildBundle({ out: out ? path.resolve(out) : "" })
    .then((release) => console.log(JSON.stringify(release)))
    .catch((error) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(1);
    });
}
