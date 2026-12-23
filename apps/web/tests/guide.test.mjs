import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

import { registerProductionAliases } from "./fixtures/ts-alias-hooks.mjs";
import { mayOpen, settingsJumpEntries, settingsNav, SETTINGS_PERMISSIONS } from "../src/lib/settings-menu.mjs";

// The Knowledge center (Settings → Knowledge center, once the Guide): its data (src/lib/guide), the page component, the printable file, and
// that every setting, command, page and address it names exists in the code it describes.
registerProductionAliases();
const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const guide = await import("../src/lib/guide/index.ts");
const { guideHtml, htmlAnchor } = await import("../src/lib/guide/html.ts");
const view = await import("../src/components/guide/guide-view.tsx");

const { GUIDE_TOPICS, GUIDE_INTRO, GUIDE_HREF, GUIDE_NAME, GUIDE_CATEGORIES, guideTopic, guideJumpEntries, guideCategoryOf, inlineParts } = guide;
const { searchGuide, searchWords } = await import("../src/lib/guide/search.ts");
const repo = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");
const exists = (path) => existsSync(new URL(`../../../${path}`, import.meta.url));
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

/** Every piece of text in the guide (with its marks), and every line of every command block. */
function texts() {
  const out = [...GUIDE_INTRO];
  const lines = [];
  for (const topic of GUIDE_TOPICS) {
    out.push(topic.summary);
    for (const section of topic.sections) {
      for (const block of section.blocks) {
        if (block.kind === "p" || block.kind === "note") out.push(block.text);
        if (block.kind === "list" || block.kind === "steps") out.push(...block.items);
        if (block.kind === "table") out.push(...block.head, ...block.rows.flat());
        if (block.kind === "code") {
          lines.push(...block.lines);
          if (block.caption) out.push(block.caption);
        }
        if (block.kind === "commands") {
          for (const v of block.variants) {
            lines.push(...v.lines);
            if (v.note) out.push(v.note);
          }
          if (block.caption) out.push(block.caption);
        }
      }
    }
  }
  return { out, lines };
}
const codeSpans = () =>
  texts()
    .out.flatMap((text) => inlineParts(text))
    .filter((part) => part.kind === "code")
    .map((part) => part.text);
const links = () =>
  texts()
    .out.flatMap((text) => inlineParts(text))
    .filter((part) => part.kind === "link");

test("the topics, category by category, each with a title, a summary and sections; slugs and anchors unique and safe", () => {
  assert.deepEqual(
    GUIDE_TOPICS.map((t) => t.slug),
    ["install", "first-sign-in", "licence", "self-check-and-help", "faq", "people-and-access", "single-sign-on", "protection-modes", "data-detection", "ai-system-approvals", "red-teaming", "compliance", "browser-extension-rollout", "network", "https", "email", "integrations", "alerts-and-siem", "backups", "updates", "audit-and-evidence", "sizing", "troubleshooting", "for-employees"],
  );
  const slug = /^[a-z0-9]+(-[a-z0-9]+)*$/;
  for (const topic of GUIDE_TOPICS) {
    assert.match(topic.slug, slug);
    assert.ok(topic.title && topic.summary && topic.sections.length >= 2, topic.slug);
    const ids = topic.sections.map((s) => s.id);
    assert.equal(new Set(ids).size, ids.length, `${topic.slug}: section ids repeat`);
    for (const section of topic.sections) {
      assert.match(section.id, slug, `${topic.slug}#${section.id}`);
      assert.ok(section.title && section.blocks.length, `${topic.slug}#${section.id}`);
      // A section id never takes the id of a heading in the page (each section's h2 is "<id>-title").
      assert.ok(!ids.includes(`${section.id}-title`));
    }
    assert.equal(guideTopic(topic.slug), topic);
  }
  // In the one-file guide every anchor is unique across topics.
  const anchors = GUIDE_TOPICS.flatMap((t) => [htmlAnchor(t.slug), ...t.sections.map((s) => htmlAnchor(t.slug, s.id))]);
  assert.equal(new Set(anchors).size, anchors.length);
  assert.equal(guideTopic("nope"), undefined);
});

test("every topic renders on its page: title, each section with its anchor, who may do it, commands and tables", () => {
  for (const topic of GUIDE_TOPICS) {
    const html = renderToStaticMarkup(createElement(view.GuidePage, { current: topic.slug }, createElement(view.GuideArticle, { topic })));
    assert.match(html, /class="ftr-settings" data-ui="settings-guide"/);
    assert.ok(html.includes(`data-topic="${topic.slug}"`), topic.slug);
    for (const section of topic.sections) {
      assert.ok(html.includes(`id="${section.id}"`), `${topic.slug}#${section.id}`);
      // The contents on the left link to each section of the topic open.
      assert.ok(html.includes(`href="#${section.id}"`), `${topic.slug}: toc #${section.id}`);
      if (section.who) assert.ok(html.includes(`<span class="chip role">${section.who.replace(/&/g, "&amp;")}</span>`), section.who);
    }
    // Every topic in the contents, the one open marked.
    for (const other of GUIDE_TOPICS) assert.ok(html.includes(`href="${GUIDE_HREF}/${other.slug}"`), other.slug);
    assert.ok(html.includes('aria-current="page"'));
    for (const section of topic.sections)
      for (const block of section.blocks) {
        if (block.kind === "code") assert.ok(html.includes("<pre class=\"code\">"));
        if (block.kind === "commands") for (const v of block.variants) assert.ok(html.includes(`data-variant="${v.label}"`), v.label);
        if (block.kind === "table") assert.ok(html.includes(`<table class="guide-table cols-${block.head.length}">`) && html.includes(`data-label="`));
      }
    // No mark is left unrendered.
    assert.ok(!/`|\*\*|\]\(/.test(html.replace(/<pre[\s\S]*?<\/pre>/g, "")), topic.slug);
  }
  const first = renderToStaticMarkup(createElement(view.GuidePage, null, createElement(view.GuideIndex)));
  for (const topic of GUIDE_TOPICS) assert.ok(first.includes(`href="${GUIDE_HREF}/${topic.slug}"`) && first.includes(topic.title.replace(/'/g, "&#x27;")));
});

test("the page component is one page per topic, made at build time, in FTR's Settings look", () => {
  const page = source("app/settings/guide/[topic]/page.tsx");
  assert.match(page, /generateStaticParams/);
  assert.match(page, /dynamicParams = false/);
  assert.match(page, /notFound\(\)/);
  assert.ok(page.includes('import "../../ftr-settings.css"') && source("app/settings/guide/page.tsx").includes('import "../ftr-settings.css"'));
  const css = source("app/settings/ftr-settings.css");
  for (const rule of [".ftr-settings .guide-wrap", ".ftr-settings .guide-toc", "@media (max-width: 1100px)", "@media (max-width: 600px)"]) assert.ok(css.includes(rule), rule);
});

test("the Knowledge center is in the Settings menu under System, by Get help and About, for everyone; Jump to and Get help lead to it", () => {
  const ALL = ["settings.manage", "support.manage"];
  const system = settingsNav(ALL).find((g) => g.label === "System").items.map((i) => i.label);
  assert.equal(GUIDE_NAME, "Knowledge center");
  assert.deepEqual(system.slice(-3), ["Get help", GUIDE_NAME, "About"]);
  assert.equal(SETTINGS_PERMISSIONS["/settings/guide"], null);
  assert.ok(mayOpen("/settings/guide", []) && mayOpen("/settings/guide", ["dashboard.view"]));
  assert.ok(settingsJumpEntries(ALL).some((e) => e.href === "/settings/guide" && e.sub === "Settings · System"));
  // Jump to (Ctrl K) lists the guide and each topic for everyone, whatever their role.
  const entries = guideJumpEntries();
  assert.equal(entries[0].href, GUIDE_HREF);
  assert.equal(entries[0].title, GUIDE_NAME);
  for (const entry of entries.slice(1)) assert.match(entry.title, /^Knowledge center: /);
  for (const topic of GUIDE_TOPICS) assert.ok(entries.some((e) => e.href === `${GUIDE_HREF}/${topic.slug}`), topic.slug);
  assert.match(source("components/jump-to.tsx"), /\.\.\.guideJumpEntries\(\)/);
  for (const page of ["app/help/page.tsx", "app/settings/help/page.tsx"]) assert.match(source(page), /href=\{GUIDE_HREF\} data-guide-link/, page);
});

// Words in `code` that are not settings: the hands-off replies.
const NOT_SETTINGS = new Set(["PAUSE", "RESUME", "RUN", "STATUS", "STOP", "SOLVED"]);

test("every setting the guide names exists in deploy/.env.example, deploy/compose.yaml, deploy/install.sh or the API's config", () => {
  const corpus = [repo("deploy/.env.example"), repo("deploy/compose.yaml"), repo("deploy/install.sh")].join("\n");
  const config = repo("apps/api/app/core/config.py");
  const names = new Set();
  for (const span of codeSpans()) {
    const m = /^([A-Z][A-Z0-9_]+)(=.*)?$/.exec(span);
    if (m && !NOT_SETTINGS.has(m[1])) names.add(m[1]);
  }
  for (const line of texts().lines) for (const m of line.matchAll(/-e ([A-Z][A-Z0-9_]+)=/g)) names.add(m[1]);
  assert.ok(names.size > 60, `only ${names.size} settings found`);
  for (const name of names) {
    const known = new RegExp(`\\b${name}\\b`).test(corpus) || new RegExp(`^\\s+${name.toLowerCase()}: `, "m").test(config);
    assert.ok(known, `${name} is not a setting of Hawk AI`);
  }
});

test("defaults in the settings tables are deploy/.env.example's, and the dates and times are the code's", () => {
  const example = Object.fromEntries(
    repo("deploy/.env.example")
      .split("\n")
      .map((line) => /^([A-Z][A-Z0-9_]+)=(.*)$/.exec(line))
      .filter(Boolean)
      .map((m) => [m[1], m[2]]),
  );
  let checked = 0;
  for (const topic of GUIDE_TOPICS)
    for (const section of topic.sections)
      for (const block of section.blocks) {
        if (block.kind !== "table" || block.head[1] !== "Default") continue;
        for (const [name, value] of block.rows) {
          const key = /^`([A-Z][A-Z0-9_]+)`$/.exec(name)?.[1];
          const given = /^`([^`]+)`$/.exec(value)?.[1];
          if (key && given && example[key]) {
            assert.equal(given, example[key], `${key}: the guide says ${given}, deploy/.env.example ${example[key]}`);
            checked += 1;
          }
        }
      }
  assert.ok(checked >= 10, `${checked} defaults checked`);
  const all = texts().out.join("\n");
  // No trial (HK-00.03.63): the service has none, and the guide says so and never promises one.
  assert.doesNotMatch(repo("apps/api/app/services/activation_service.py"), /TRIAL_HOURS/);
  assert.match(all, /There is no trial\./);
  assert.doesNotMatch(all, /3-day trial|3 days \(72 hours\)/);
  assert.match(repo("apps/api/app/services/activation_service.py"), /MAX_FILE_BYTES = 16 \* 1024/);
  assert.match(all, /any file over 16 KB/);
  assert.doesNotMatch(all, /January 2027|product activation code|Activation codes|`HK1\./);
  assert.match(repo("apps/api/app/services/activation_service.py"), /WARN_DAYS = 30/);
  assert.match(repo("deploy/.env.example"), /UPDATE_START_TIMEOUT_SECONDS=150/);
  assert.match(all, /within 150 seconds/);
  assert.match(repo("apps/api/app/services/first_run_service.py"), /DEFAULT_ADMIN_EMAIL = "admin@hawk.local"/);
  assert.match(repo("apps/api/app/services/passwords.py"), /MIN_PASSWORD_LENGTH = 12/);
  assert.match(repo("apps/api/app/services/account_security.py"), /LOCK_SECONDS = 15 \* 60/);
  assert.match(repo("apps/api/app/core/config.py"), /session_idle_minutes: int = 480/);
  assert.match(all, /not used for 8 hours/);
});

test("every command the guide gives exists: CLI modules and their flags, scripts, tools and compose services", () => {
  const services = new Set([...repo("deploy/compose.yaml").split("\nservices:\n")[1].matchAll(/^  ([a-z]+):$/gm)].map((m) => m[1]));
  assert.ok(services.has("api") && services.has("worker") && services.has("beat") && services.has("updater"));
  const all = [...codeSpans(), ...texts().lines, ...texts().out];
  let modules = 0;
  for (const line of all) {
    for (const m of line.matchAll(/python3? -m app\.cli\.([a-z_]+)((?: [^\s`]+)*)/g)) {
      const file = `apps/api/app/cli/${m[1]}.py`;
      assert.ok(exists(file), file);
      for (const flag of m[2].match(/--[a-z-]+/g) ?? []) assert.ok(repo(file).includes(flag), `${file} has no ${flag}`);
      modules += 1;
    }
    for (const m of line.matchAll(/\b((?:tools|deploy|scripts)\/[\w./-]+\.(?:py|sh|mjs))/g)) assert.ok(exists(m[1]), m[1]);
    // In a command itself (a `code` span or a command block line), not in the sentence around it.
    const compose = !line.includes("`") && /docker compose -f deploy\/compose\.yaml (exec|run|stop|restart|logs|ps|up|down)((?: \S+)*)/.exec(line);
    if (compose) {
      const words = compose[2].replace(/<[^>]*>/g, "x").trim().split(/\s+/).filter(Boolean);
      const named = [];
      for (let i = 0; i < words.length; i += 1) {
        if (words[i] === "-e" || words[i] === "--tail") i += 1;
        else if (!words[i].startsWith("-")) named.push(words[i]);
      }
      const wanted = compose[1] === "exec" || compose[1] === "run" ? named.slice(0, 1) : ["up", "down", "ps"].includes(compose[1]) ? [] : named;
      for (const service of wanted) assert.ok(services.has(service), `${line}: no service ${service}`);
    }
  }
  assert.ok(modules >= 10, `${modules} CLI commands`);
  for (const cli of ["reset_admin", "https", "restore", "backup", "audit_verify", "integrity"]) assert.ok(all.some((l) => l.includes(`app.cli.${cli}`)), cli);
  assert.ok(all.some((l) => l === "sudo deploy/install.sh"));
  // The restore's dry run, then --yes after stopping api, worker and beat: as app/cli/restore.py prints it.
  const restore = repo("apps/api/app/cli/restore.py");
  assert.ok(restore.includes("docker compose -f deploy/compose.yaml stop api worker beat"));
  assert.ok(texts().lines.includes("docker compose -f deploy/compose.yaml stop api worker beat"));
  assert.ok(repo("apps/api/app/cli/https.py").includes("docker compose -f deploy/compose.yaml exec api python -m app.cli.https both"));
  // The containers see BACKUP_DIR as /backups (the path the restore commands use).
  assert.match(repo("deploy/compose.yaml"), /BACKUP_DIR: \/backups/);
});

test("every page and address the guide links to exists", () => {
  for (const link of links()) {
    if (link.href.startsWith(`${GUIDE_HREF}/`)) {
      const [slug, section] = link.href.slice(GUIDE_HREF.length + 1).split("#");
      const topic = guideTopic(slug);
      assert.ok(topic, link.href);
      if (section) assert.ok(topic.sections.some((s) => s.id === section), link.href);
    } else {
      assert.match(link.href, /^\/settings\/[a-z-]+$/, link.href);
      assert.ok(existsSync(new URL(`../src/app${link.href}/page.tsx`, import.meta.url)), link.href);
    }
  }
  const spans = codeSpans();
  assert.ok(spans.includes("/.well-known/hawk-evidence-keys.json"));
  assert.match(repo("apps/api/app/services/evidence_signing.py"), /\/\.well-known\/hawk-evidence-keys\.json/);
  const main = repo("apps/api/app/main.py");
  for (const span of spans.filter((s) => s.startsWith("/api/health"))) assert.ok(main.includes(`@app.get("${span.slice(4)}")`), span);
  assert.match(repo("apps/api/app/services/https_proxy.py"), /handle_path \/api\/\*/);
});

test("the printable file: one self-contained HTML document with every topic, its contents and working anchors", () => {
  const html = guideHtml({ version: "HK-00.02.01", generatedAt: "2026-11-26" });
  assert.match(html, /^<!doctype html>/);
  assert.match(html, /<meta name="viewport"/);
  assert.ok(!/<script|<link |src="http|@import/i.test(html), "nothing loaded from outside");
  assert.ok(html.includes("HK-00.02.01"));
  const ids = [...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(ids).size, ids.length, "ids repeat");
  for (const m of html.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(m[1]), `#${m[1]}`);
  for (const topic of GUIDE_TOPICS) {
    assert.ok(ids.includes(topic.slug));
    for (const section of topic.sections) assert.ok(ids.includes(`${topic.slug}--${section.id}`));
  }
  // Console links become page names; guide links stay inside the file.
  assert.ok(!html.includes('href="/settings'));
  assert.match(html, /<span class="page">Settings → HTTPS<\/span>/);
  assert.ok(repo("apps/web/scripts/build-guide-html.mjs").includes("process.argv[2]"));
});

test("the guide ships as console pages, not as Markdown files", () => {
  for (const path of ["apps/web/src/lib/guide", "apps/web/src/app/settings/guide"]) assert.ok(exists(path));
  assert.ok(!exists("docs/guide.md") && !exists("apps/web/src/lib/guide/README.md"));
});

test("the install guide covers macOS and Windows with Podman, with the appliance's real ports, volume and certificate path", () => {
  const install = guideTopic("install");
  const podman = install.sections.find((s) => s.id === "podman-mac-windows");
  const trust = install.sections.find((s) => s.id === "trust-certificate");
  assert.ok(podman && trust);
  const lines = (section) => section.blocks.flatMap((b) => (b.kind === "code" ? b.lines : b.kind === "commands" ? b.variants.flatMap((v) => v.lines) : []));
  const text = (section) => section.blocks.flatMap((b) => (b.kind === "steps" || b.kind === "list" ? b.items : b.kind === "code" || b.kind === "commands" ? [] : [b.text])).join("\n");
  const run = "podman run -d --name hawk-ai -p 8443:8443 -p 8080:8080 -e PORT=8443 -e HTTP_REDIRECT_PORT=8080 -e HAWK_HOST=localhost -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest";
  assert.ok(lines(podman).includes("podman machine init") && lines(podman).includes("podman machine start"));
  assert.ok(lines(podman).includes(run));
  assert.ok(lines(podman).some((l) => l.includes("--pull=always") && l.includes("-v hawk-ai:/data")));
  assert.match(text(podman), /Podman Desktop/);
  assert.match(podman.blocks.find((b) => b.kind === "note").text, /hk-installer/);
  // What the command relies on is what the appliance image really has.
  const dockerfile = repo("infra/Dockerfile.appliance");
  assert.match(dockerfile, /EXPOSE 8443 8080/);
  assert.match(dockerfile, /VOLUME \["\/data"\]/);
  assert.match(dockerfile, /HAWK_DATA_DIR=\/data\/hawk/);
  const appliance = repo("infra/appliance/rootfs/usr/local/bin/hawk-appliance");
  for (const name of ["HAWK_HOST", "PORT", "HTTP_REDIRECT_PORT"]) assert.ok(appliance.includes(`"${name}"`), name);
  // The certificate the trust steps copy is where the API makes the self-signed one (HAWK_DATA_DIR/tls/self-signed.crt).
  assert.ok(lines(trust).includes("podman cp hawk-ai:/data/hawk/tls/self-signed.crt hawk-ai.crt"));
  assert.match(repo("apps/api/app/services/https_manager.py"), /self\.dir = self\.data_dir \/ "tls"/);
  assert.match(repo("apps/api/app/services/tls_service.py"), /directory \/ "self-signed\.crt"/);
  assert.match(text(trust), /Keychain Access[\s\S]*Always Trust/);
  assert.match(text(trust), /certmgr\.msc[\s\S]*Trusted Root Certification Authorities/);
  assert.match(text(trust), /browser extension/);
});

test("every host command for the one container comes for Podman first and Docker second, each line with a Copy button", () => {
  const install = guideTopic("install");
  for (const section of install.sections.filter((s) => ["one-command", "one-command-update", "podman-mac-windows", "trust-certificate", "self-update", "host-auto-update"].includes(s.id))) {
    const blocks = section.blocks.filter((b) => b.kind === "commands");
    assert.ok(blocks.length, section.id);
    // Only Podman's own machine (macOS, Windows) has no Docker counterpart.
    assert.ok(!section.blocks.some((b) => b.kind === "code" && !b.lines.every((l) => l.startsWith("podman machine "))), `${section.id}: a command block for one engine only`);
    for (const block of blocks) {
      const labels = block.variants.map((v) => v.label);
      const firstDocker = labels.findIndex((l) => /Docker/.test(l));
      assert.ok(labels.some((l) => /Podman/.test(l)) && firstDocker >= 0, `${section.id}: ${labels}`);
      assert.ok(labels.findIndex((l) => /Podman/.test(l)) < firstDocker, `${section.id}: Podman first`);
    }
  }
  const self = install.sections.find((s) => s.id === "self-update");
  const enable = self.blocks.find((b) => b.kind === "commands").variants;
  const by = (re) => enable.find((v) => re.test(v.label)).lines.join("\n");
  assert.match(by(/rootless/), /-v "\$XDG_RUNTIME_DIR\/podman\/podman\.sock:\/run\/hawk\/engine\.sock"/);
  assert.match(by(/rootful/), /-v \/run\/podman\/podman\.sock:\/run\/hawk\/engine\.sock/);
  assert.match(by(/^Docker/), /-v \/var\/run\/docker\.sock:\/run\/hawk\/engine\.sock/);
  for (const v of enable) assert.match(v.lines.join("\n"), /--label ai\.hawk\.appliance=app --security-opt label=disable/);
  assert.match(self.blocks.find((b) => b.kind === "note").text, /rootless Podman/);
  const host = install.sections.find((s) => s.id === "host-auto-update").blocks.find((b) => b.kind === "commands").variants;
  const all = host.map((v) => v.lines.join("\n")).join("\n");
  for (const needle of ["AutoUpdate=registry", "systemctl --user enable --now podman-auto-update.timer", "launchctl load", "Register-ScheduledTask", "/etc/cron.d/hawk-ai-update"]) assert.ok(all.includes(needle), needle);
  // The page renders a Copy button for each line of each engine (every tab is in the page, the others hidden).
  const html = renderToStaticMarkup(createElement(view.GuideArticle, { topic: install }));
  const lineCount = install.sections.flatMap((s) => s.blocks).filter((b) => b.kind === "commands").flatMap((b) => b.variants).reduce((n, v) => n + v.lines.length, 0);
  const codeBlocks = install.sections.flatMap((s) => s.blocks).filter((b) => b.kind === "code").length;
  assert.equal((html.match(/<code data-command="true">/g) ?? []).length, lineCount);
  assert.equal((html.match(/>Copy<\/button>/g) ?? []).length, lineCount + codeBlocks);
  // The printed guide shows every engine's commands, labelled.
  const printed = guideHtml();
  assert.ok(printed.includes("<strong>Podman (rootless, recommended)</strong>") && printed.includes("<strong>Docker</strong>"));
  // The appliance's own printer names the same socket path and label.
  const tool = repo("apps/api/app/services/appliance.py");
  assert.ok(tool.includes('SELF_LABEL = "ai.hawk.appliance=app"') && tool.includes('ENGINE_SOCKET = "/run/hawk/engine.sock"'));
});

test("every command block of every topic has a Copy button, and every container command comes for Podman first and Docker", () => {
  for (const topic of GUIDE_TOPICS) {
    const html = renderToStaticMarkup(createElement(view.GuideArticle, { topic }));
    const blocks = topic.sections.flatMap((s) => s.blocks);
    const code = blocks.filter((b) => b.kind === "code").length;
    const lines = blocks.filter((b) => b.kind === "commands").flatMap((b) => b.variants).reduce((n, v) => n + v.lines.length, 0);
    assert.equal((html.match(/>Copy<\/button>/g) ?? []).length, code + lines, topic.slug);
    assert.equal((html.match(/<code data-block="true">/g) ?? []).length, code, topic.slug);
    // A command for the container engine (docker or podman, compose included) is never in a one-engine block, except
    // Podman's own Linux machine on macOS and Windows, which Docker has no counterpart of.
    for (const block of blocks.filter((b) => b.kind === "code")) {
      for (const line of block.lines) assert.ok(!/^\s*(sudo )?(docker|podman)\b/.test(line) || /^podman machine /.test(line), `${topic.slug}: ${line}`);
    }
    for (const block of blocks.filter((b) => b.kind === "commands")) {
      const labels = block.variants.map((v) => v.label);
      if (!block.variants.some((v) => v.lines.some((l) => /\b(docker|podman)\b/.test(l)))) continue;
      const podman = labels.findIndex((l) => /Podman/.test(l));
      const docker = labels.findIndex((l) => /Docker/.test(l));
      assert.ok(podman >= 0 && docker > podman, `${topic.slug}: ${labels}`);
    }
  }
  // The one container's commands run Hawk AI's own CLI through its `hawk` (as the application, with its settings).
  const lost = guideTopic("first-sign-in").sections.find((s) => s.id === "lost-admin-password").blocks.find((b) => b.kind === "commands");
  assert.deepEqual(lost.variants.map((v) => v.label), ["Podman (one container)", "Docker (one container)", "Docker Compose (deploy/)"]);
  assert.equal(lost.variants[0].lines[0], "podman exec -it hawk-ai hawk python -m app.cli.reset_admin");
  assert.equal(lost.variants[1].lines[0], "docker exec -it hawk-ai hawk python -m app.cli.reset_admin");
  assert.match(repo("infra/appliance/rootfs/usr/local/bin/hawk"), /docker exec -it hawk-ai hawk python -m app\.cli\.reset_admin/);
  // A staged restore is applied by the one container's own start (its migrate step runs app/cli/prestart.py).
  assert.match(repo("apps/api/app/cli/prestart.py"), /apply_pending_restore/);
});

test("Copy buttons read Copied for two seconds once they have copied", () => {
  const button = source("components/copy-button.tsx");
  assert.match(button, /export const COPIED_MS = 2000;/);
  assert.match(button, /\{copied \? "Copied" : label\}/);
  assert.match(button, /setTimeout\(\(\) => setSaid\(""\), COPIED_MS\)/);
});

test("each page has one h1: the topic's name, or Knowledge center on the first page", () => {
  for (const topic of GUIDE_TOPICS) {
    const html = renderToStaticMarkup(createElement(view.GuidePage, { current: topic.slug }, createElement(view.GuideArticle, { topic })));
    const h1 = [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/g)].map((m) => m[1]);
    assert.deepEqual(h1, [topic.title.replace(/&/g, "&amp;").replace(/'/g, "&#x27;")], topic.slug);
  }
  const first = renderToStaticMarkup(createElement(view.GuidePage, null, createElement(view.GuideIndex)));
  assert.deepEqual([...first.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/g)].map((m) => m[1]), ["Knowledge center"]);
});

test("the install guide's ports are the ones the running container uses, and Settings → Updates fills in its own", () => {
  const install = guideTopic("install");
  const lines = install.sections.flatMap((s) => s.blocks).flatMap((b) => (b.kind === "commands" ? b.variants.flatMap((v) => v.lines) : b.kind === "code" ? b.lines : []));
  // Every published port pair is HTTPS then plain http, and a non-default one is said with PORT / HTTP_REDIRECT_PORT
  // in the same command, so the container knows the address people type (its settings keep them for later starts).
  for (const line of lines.flatMap((l) => l.split("\n"))) {
    const https = /-p (\d+):8443/.exec(line)?.[1];
    const http = /-p (\d+):8080/.exec(line)?.[1];
    if (!https) continue;
    assert.ok(http, line);
    if (https !== "443" && /\brun\b/.test(line) && /-e HAWK_HOST/.test(line)) assert.ok(line.includes(`-e PORT=${https}`) && line.includes(`-e HTTP_REDIRECT_PORT=${http}`), line);
  }
  // The defaults are the API's (app/services/appliance.py run_command) and the container's (hawk-appliance).
  const tool = repo("apps/api/app/services/appliance.py");
  assert.match(tool, /https_port = _port\(env, "PORT", 443\)/);
  assert.match(tool, /http_port = _port\(env, "HTTP_REDIRECT_PORT", 80\)/);
  assert.match(tool, /-p \{https_port\}:8443 -p \{http_port\}:8080/);
  const appliance = repo("infra/appliance/rootfs/usr/local/bin/hawk-appliance");
  assert.match(appliance, /https_port = _port\(env\.get\("PORT"\), 443\)/);
  assert.match(appliance, /http_port = _port\(env\.get\("HTTP_REDIRECT_PORT"\), 80\)/);
  // Each section that gives commands for an existing container says they use the defaults and where yours are.
  for (const id of ["one-command-update", "self-update", "host-auto-update"]) {
    const notes = install.sections.find((s) => s.id === id).blocks.filter((b) => b.kind === "note").map((b) => b.text);
    assert.ok(notes.some((t) => /default ports, 443 and 80/.test(t) && /Settings → Updates\]\(\/settings\/updates\)/.test(t)), id);
  }
});

test("short names for a topic (/settings/guide/people) redirect to the topic instead of page not found", async () => {
  const { GUIDE_SLUG_ALIASES, guideAliasRedirects } = await import("../src/lib/guide/aliases.mjs");
  const slugs = new Set(GUIDE_TOPICS.map((topic) => topic.slug));
  for (const [alias, slug] of Object.entries(GUIDE_SLUG_ALIASES)) {
    assert.ok(slugs.has(slug), `${alias} opens ${slug}, a topic`);
    assert.ok(!slugs.has(alias), `${alias} is not a topic's own slug`);
    assert.match(alias, /^[a-z0-9-]+$/);
  }
  // The names in the test report.
  assert.equal(GUIDE_SLUG_ALIASES.people, "people-and-access");
  assert.equal(GUIDE_SLUG_ALIASES.audit, "audit-and-evidence");
  assert.equal(GUIDE_SLUG_ALIASES.approvals, "ai-system-approvals");
  assert.equal(GUIDE_SLUG_ALIASES["self-check"], "self-check-and-help");
  const { hawkNextConfig } = await import("../next.config.mjs");
  const redirects = await hawkNextConfig("phase-development-server", undefined, {}).redirects();
  assert.deepEqual(redirects, guideAliasRedirects());
  assert.deepEqual(redirects.find((entry) => entry.source === "/settings/guide/people"), {
    source: "/settings/guide/people",
    destination: "/settings/guide/people-and-access",
    permanent: false,
  });
});

test("every topic is in exactly one category, and the categories order the topics, the contents and the first page", () => {
  assert.deepEqual(
    GUIDE_CATEGORIES.map((c) => c.title),
    ["Get started", "Users & access", "Protect", "Roll out", "Integrate", "Operate", "For your employees"],
  );
  const listed = GUIDE_CATEGORIES.flatMap((c) => c.slugs);
  assert.deepEqual(listed, GUIDE_TOPICS.map((t) => t.slug));
  assert.equal(new Set(listed).size, listed.length);
  for (const topic of GUIDE_TOPICS) assert.ok(guideCategoryOf(topic.slug), topic.slug);
  assert.equal(guideCategoryOf("for-employees").id, "for-your-employees");
  // The first page: a card per category with its topics; the search box above them.
  const first = renderToStaticMarkup(createElement(view.GuidePage, null, createElement(view.GuideIndex)));
  for (const category of GUIDE_CATEGORIES) assert.ok(first.includes(`id="${category.id}"`) && first.includes(category.title.replace(/&/g, "&amp;")), category.id);
  assert.match(first, /<input[^>]*type="search"[^>]*data-guide-search/);
  // The contents name every category.
  const page = renderToStaticMarkup(createElement(view.GuidePage, { current: "sizing" }, createElement(view.GuideArticle, { topic: guideTopic("sizing") })));
  for (const category of GUIDE_CATEGORIES) assert.ok(page.includes(`<span class="guide-toc-cat">${category.title.replace(/&/g, "&amp;")}</span>`), category.id);
  assert.match(page, /Knowledge center · Operate · /);
  // Category ids never take a topic's or a section's anchor.
  for (const category of GUIDE_CATEGORIES) assert.equal(guideTopic(category.id), undefined);
  // The printed file is grouped the same way, under its new name.
  const html = guideHtml();
  assert.match(html, /<title>Hawk AI knowledge center<\/title>/);
  for (const category of GUIDE_CATEGORIES) assert.ok(html.includes(`id="cat-${category.id}"`), category.id);
});

test("search finds sections by every word typed, titles first, and links to the section", () => {
  assert.deepEqual(searchWords(""), []);
  assert.deepEqual(searchWords("  a "), []);
  assert.deepEqual(searchWords("Backup KEY backup"), ["backup", "key"]);
  const key = searchGuide("backup key");
  assert.ok(key.length > 0);
  assert.equal(key[0].href, `${GUIDE_HREF}/backups#backup-key`);
  for (const result of key) assert.match(result.href, new RegExp(`^${GUIDE_HREF}/[a-z0-9-]+(#[a-z0-9-]+)?$`));
  // Every word must be found; nothing matches nonsense.
  assert.deepEqual(searchGuide("zzqxv"), []);
  assert.deepEqual(searchGuide("saml zzqxv"), []);
  // Text inside tables and commands is found, and the snippet shows it without marks.
  const workers = searchGuide("API_WORKERS");
  assert.ok(workers.some((r) => r.href === `${GUIDE_HREF}/sizing#api-workers`));
  const trial = searchGuide("free trial");
  assert.ok(trial.some((r) => r.href === `${GUIDE_HREF}/faq#licence`));
  for (const result of [...key, ...trial]) assert.ok(!/\*\*|\]\(/.test(result.snippet), result.snippet);
  // Accents and case do not matter; at most 20 results.
  assert.ok(searchGuide("LICENCE").length > 0);
  assert.ok(searchGuide("the").length <= 20);
  assert.match(source("components/guide/guide-search.tsx"), /^"use client";/);
});

test("the new topics: sizing without prices, the employees' page quoting the extension, and the FAQ linking to full topics", () => {
  const all = (slug) => {
    const topic = guideTopic(slug);
    return [topic.summary, ...topic.sections.flatMap((s) => [s.title, ...s.blocks.flatMap((b) => (b.kind === "p" || b.kind === "note" ? [b.text] : b.kind === "table" ? [...b.head, ...b.rows.flat()] : b.kind === "list" || b.kind === "steps" ? b.items : []))])].join("\n");
  };
  const sizing = all("sizing");
  assert.doesNotMatch(sizing, /US\$|\$\d|€|£|per month|cost/i);
  for (const row of ["Up to 20", "Up to 50", "Up to 100", "Up to 200", "Up to 500", "Up to 1,000", "Over 1,000"]) assert.ok(sizing.includes(row), row);
  assert.match(sizing, /99\.96%/);
  assert.match(repo("deploy/.env.example"), /3 by default, for up to about 200 browsers on 4 CPU cores\. 5 or 6 for 300 or more, on 8 cores/);
  assert.match(repo("infra/appliance/rootfs/etc/s6-overlay/s6-rc.d/api/run"), /--workers "\$\{API_WORKERS:-3\}"/);
  assert.match(repo("infra/appliance/rootfs/etc/s6-overlay/s6-rc.d/postgres/run"), /max_connections=200/);
  assert.match(repo("apps/api/app/core/config.py"), /db_pool_size: int = 20\n\s+db_max_overflow: int = 30/);
  assert.match(sizing, /up to 50 database connections/);
  assert.match(sizing, /built-in database allows 200/);
  // The container does not keep API_WORKERS between creations (not among the settings it remembers).
  assert.doesNotMatch(repo("infra/appliance/rootfs/usr/local/bin/hawk-appliance").split("REMEMBER = (")[1].split(")")[0], /API_WORKERS/);
  // Every message the employees' page quotes is the extension's own wording.
  const employees = all("for-employees");
  const ui = ["extension/src/ui/banner.ts", "extension/src/ui/account-banner.ts", "extension/src/ui/interstitial.ts", "extension/src/ui/blocked-page-view.ts"].map(repo).join("\n");
  for (const quoted of [
    "Security warning for ",
    "Action blocked for ",
    "Justification required",
    "Request review",
    "Submit & Continue",
    "Request blocked by enterprise policy",
    "This AI site is blocked",
    "Approved AI tools you can use instead",
    "You are using a personal ",
    "Hawk AI redacted sensitive data before sending",
    "Hawk AI protection is not active",
    "Hawk AI licence is full",
    "Monitoring mode on ",
    "Cancel",
    "Continue",
    "Sign in",
  ]) {
    assert.ok(ui.includes(quoted), `the extension does not say: ${quoted}`);
    assert.ok(employees.includes(quoted.trim()), `the page does not quote: ${quoted}`);
  }
  assert.match(repo("extension/src/content-redaction.ts"), /maxChars = 400/);
  assert.match(employees, /at most 400 characters/);
  assert.match(repo("extension/src/content-script.ts"), /Monitor never shows a warning or asks for a justification/);
  assert.match(repo("extension/src/content-script.ts"), /A file's justification that could not be recorded does not let the file through\./);
  assert.match(employees, /Gmail, Outlook and Slack/);
  // The FAQ: every answer links to the topic with the whole answer.
  for (const section of guideTopic("faq").sections)
    for (const block of section.blocks.filter((b) => b.kind === "table"))
      for (const [question, answer] of block.rows) assert.ok(inlineParts(answer).some((p) => p.kind === "link" && p.href.startsWith(`${GUIDE_HREF}/`)), question);
  const questions = guideTopic("faq").sections.flatMap((s) => s.blocks.flatMap((b) => (b.kind === "table" ? b.rows : [])));
  assert.ok(questions.length >= 10 && questions.length <= 15, `${questions.length} questions`);
});
