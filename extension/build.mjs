import { build, context } from "esbuild";

const watch = process.argv.includes("--watch");
const pilot = process.argv.includes("--pilot");
const buildHash = String(process.env.HAWK_EXTENSION_BUILD_HASH || "dev").trim() || "dev";
// The packaging scripts build into a folder of their own, so two of them (or a test run) never share dist/.
const outDir = String(process.env.HAWK_EXTENSION_OUT_DIR || "dist").trim() || "dist";

const shared = {
  bundle: true,
  format: "esm",
  target: "es2022",
  minify: pilot,
  sourcemap: !pilot,
  legalComments: pilot ? "none" : "inline",
  define: {
    __HAWK_EXTENSION_BUILD_HASH__: JSON.stringify(buildHash),
  },
  logLevel: "info",
};

const tasks = [
  {
    entryPoints: ["src/service-worker.ts"],
    outfile: `${outDir}/service-worker.js`,
  },
  {
    entryPoints: ["src/content-script.ts"],
    outfile: `${outDir}/content-script.js`,
    format: "iife",
  },
  {
    // The page-world hook for file pickers (manifest "world": "MAIN"): self-contained, no imports from the rest.
    entryPoints: ["src/page-world/file-picker-hook.ts"],
    outfile: `${outDir}/file-picker-hook.js`,
    format: "iife",
  },
  {
    entryPoints: ["src/options.ts"],
    outfile: `${outDir}/options.js`,
  },
  {
    entryPoints: ["src/blocked-page.ts"],
    outfile: `${outDir}/blocked-page.js`,
  },
];

for (const task of tasks) {
  if (watch) {
    const ctx = await context({
      ...shared,
      ...task,
      write: true,
    });
    await ctx.watch();
  } else {
    await build({
      ...shared,
      ...task,
      write: true,
    });
  }
}
