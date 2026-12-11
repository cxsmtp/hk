/**
 * Settings → Updates: what the page shows, laid out and worded as FTR Command Center's Updates page
 * (public/js/settings.js `updates()`), with what happens behind it from CxMissionZero (/settings/guide/updates,
 * /settings/guide/updates): the versions published as image tags, newest 3 then "Load 10 more", auto-update on by default
 * with an install hour, the latest and stable channels, and software integrity's five states.
 * The API is app/api/routers/updates.py.
 */

export type IntegrityState = "genuine" | "tampered" | "not-genuine" | "unconfirmed" | "unsigned" | "checking";

export type IntegrityOrigin = { ok: boolean; repository?: string; ref?: string; commit?: string; run?: string; signedAt?: string; logIndex?: number; reason?: string; reachable?: boolean };

export type Integrity = {
  state: IntegrityState;
  summary: string;
  at?: string;
  version?: string;
  commit?: string;
  image?: string;
  digest?: string;
  files?: { ok: boolean; checked: number; changed: string[]; missing: string[]; extra: string[]; counts: { changed: number; missing: number; extra: number } };
  origin?: IntegrityOrigin;
  repository?: string;
};

export type PublishedVersion = { version: string; label: string; digest: string; created: string; revision: string; tags: string[] };

export type UpdateEvent = { at: string; type: string; action?: string; from?: string; to?: string; by?: string; automatic?: boolean; error?: string; backup?: string };

export type UpdaterState = {
  connected: boolean;
  manages: boolean;
  heartbeat: { at: string; project: string; image: string; engine: string; engineError: string; services: Record<string, string> } | null;
  status: { id: string; action: string; version: string; tag: string; by: string; state: string; step: string; startedAt: string; finishedAt?: string; error?: string; from?: string; to?: string } | null;
  pending: { id: string; action: string; version: string; tag: string; by: string; at: string } | null;
  busy: boolean;
};

export type UpdateSettings = { auto: boolean; windowHour: number | null; channel: "latest" | "stable"; lastAutoAt: string | null; lastAutoResult: string };

/** Commands for the machine that runs Hawk AI, one set per engine or system (Podman first, Docker second). */
export type CommandVariant = { id?: string; label: string; lines: string[]; note?: string; engine?: string; system?: string };

/**
 * Self-update of the one-container install (app/services/updates/selfupdate.py): on with the container engine's
 * socket mounted at /run/hawk/engine.sock. `reason` says why it is not available; `enable` is the start command with
 * the socket, per engine; `hostAutomation` what the machine can run instead (Quadlet, cron, LaunchAgent, Scheduled Task).
 */
export type SelfUpdate = {
  available: boolean;
  reason: string;
  engine: string;
  socketMounted?: boolean;
  socket?: string;
  enable: CommandVariant[];
  hostAutomation: CommandVariant[];
};

/**
 * Hawk AI in one container (infra/Dockerfile.appliance, app/services/appliance.py): it updates itself when started
 * for self-update; otherwise the page shows the two commands that update it, typed on the machine that runs it, for
 * Podman and Docker. `commandTemplate` (Docker's, kept for older pages) and `commandTemplates` hold `{tag}`.
 */
export type ApplianceState = {
  container: string;
  volume: string;
  image: string;
  commands: string[];
  commandTemplate: string[];
  commandTemplates?: { podman: string[]; docker: string[] };
  restart: string;
  restartCommands?: { podman: string; docker: string };
  running: string;
  selfUpdate?: SelfUpdate;
};

export type UpdatesStatus = {
  /** "appliance" in the one-container install; "compose" (or absent, from an older API) otherwise. */
  mode?: "appliance" | "compose";
  /** Installed by the installer image (Podman on macOS or Windows): updated by running it again; null otherwise. */
  installer?: { commandTemplate: string; commandTemplates?: { podman: string; docker: string } } | null;
  appliance?: ApplianceState | null;
  image: string;
  images: Record<string, string>;
  running: { version: string; label: string };
  updater: UpdaterState;
  events: UpdateEvent[];
  lastCheck: { at: string; error: string; warning: string; versions: PublishedVersion[] } | null;
  updateAvailable: boolean;
  latest: PublishedVersion | null;
  settings: UpdateSettings;
  failed: string[];
  offline: boolean;
  serverTime: { zone: string; hour: number; minute: number };
  integrity: Integrity;
};

/** "0.2.0" → "HK-00.02.00" (the console's corner, apps/api/app/version.py). */
export function label(version: string): string {
  const parts = String(version || "")
    .split(".")
    .slice(0, 3)
    .map((p) => Number.parseInt(p, 10) || 0);
  while (parts.length < 3) parts.push(0);
  return `HK-${parts.map((n) => String(n).padStart(2, "0")).join(".")}`;
}

/** -1, 0 or 1, comparing "1.0.27"-style versions (FTR's cmpVer). */
export function cmpVer(a: string, b: string): number {
  const pa = String(a).split(".").map(Number);
  const pb = String(b).split(".").map(Number);
  for (let i = 0; i < 3; i += 1) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) < (pb[i] || 0) ? -1 : 1;
  return 0;
}

/** Software integrity's chip: FTR's INTEG, with CxMissionZero's five states (/settings/guide/updates). */
export const INTEG: Record<IntegrityState, [string, string]> = {
  genuine: ["ok", "Genuine"],
  tampered: ["bad", "Files changed"],
  "not-genuine": ["bad", "Not signed by the release workflow"],
  unconfirmed: ["warn", "Not confirmed yet"],
  unsigned: ["", "Development copy"],
  checking: ["", "Checking…"],
};

/** Recent events (FTR's `ev`, for the updater's events). */
export const EVENTS: Record<string, string> = {
  switch: "Switched",
  "rolled-back": "Rolled back",
  restart: "Restarted",
  failed: "Not installed",
  refused: "Refused",
  unchanged: "Already running",
};

export const eventBad = (type: string): boolean => /fail|refused|rolled/.test(type);

/** One line of an event, as FTR joins it. */
export function eventLine(e: UpdateEvent): string {
  return [e.to && e.action !== "restart" ? label(e.to) : "", e.from ? `from ${label(e.from)}` : "", e.error, e.automatic ? "by auto-update" : e.by ? `by ${e.by}` : ""].filter(Boolean).join(" · ");
}

/** The versions to show: the newest `shown` (3, then 10 more at a time) and the running one, which is always shown. */
export function visibleVersions(versions: PublishedVersion[], running: string, shown: number): { rows: PublishedVersion[]; more: number } {
  const rows = versions.filter((v, i) => i < shown || v.version === running);
  return { rows, more: Math.max(0, versions.length - rows.length) };
}

export type VersionRow = {
  chips: [string, string][];
  action: "update" | "rollback" | "commands" | null;
  why: string;
};

/** True in the one-container install (HAWK_APPLIANCE): updates are two commands on the machine, not a click. */
export const isAppliance = (u: Pick<UpdatesStatus, "mode" | "appliance"> | null | undefined): boolean => Boolean(u && u.mode === "appliance" && u.appliance);

const safeTag = (tag: string): string => (/^[0-9A-Za-z._-]{1,64}$/.test(tag) ? tag : "latest");

/** The two commands that put the one-container install on `tag` (a version, latest or stable): Docker's. */
export function applianceCommands(a: Pick<ApplianceState, "commandTemplate">, tag: string): string[] {
  return a.commandTemplate.map((line) => line.split("{tag}").join(safeTag(tag)));
}

/** The same two commands for Podman, then Docker (an older API sends Docker's only: Podman's are the same words). */
export function applianceCommandVariants(a: Pick<ApplianceState, "commandTemplate" | "commandTemplates">, tag: string): CommandVariant[] {
  const fill = (lines: string[]) => lines.map((line) => line.split("{tag}").join(safeTag(tag)));
  const docker = a.commandTemplates?.docker ?? a.commandTemplate;
  const podman = a.commandTemplates?.podman ?? docker.map((line) => line.replace(/\bdocker /g, "podman "));
  return [
    { id: "podman", label: "Podman", lines: fill(podman) },
    { id: "docker", label: "Docker", lines: fill(docker) },
  ];
}

/** True when the one-container install updates itself (the engine's socket answers and it found its container). */
export const selfUpdates = (u: Partial<Pick<UpdatesStatus, "mode" | "appliance">> | null | undefined): boolean => Boolean(u && isAppliance(u as UpdatesStatus) && u.appliance?.selfUpdate?.available);

/** Why the one-container install does not update itself, as the card says it. */
export function selfUpdateReason(a: Pick<ApplianceState, "selfUpdate"> | null | undefined): string {
  return a?.selfUpdate?.reason || "Hawk AI can't reach the container engine on this machine: the container was started without the engine's socket.";
}

/** The installer image's command, for Podman then Docker. */
export function installerVariants(i: { commandTemplate: string; commandTemplates?: { podman: string; docker: string } }, tag: string): CommandVariant[] {
  const fill = (line: string) => line.split("{tag}").join(safeTag(tag));
  const podman = i.commandTemplates?.podman ?? i.commandTemplate;
  const docker = i.commandTemplates?.docker ?? "";
  return [{ id: "podman", label: "Podman", lines: [fill(podman)] }, ...(docker ? [{ id: "docker", label: "Docker", lines: [fill(docker)] }] : [])];
}

/** A version's chips and its one action: Update now (newer), Roll back to this (older), nothing for the running one;
 * in the one-container install, the commands for it. */
export function versionRow(v: PublishedVersion, u: Pick<UpdatesStatus, "running" | "failed" | "updater"> & Partial<Pick<UpdatesStatus, "mode" | "appliance">>): VersionRow {
  const running = v.version === u.running.version;
  const failed = u.failed.includes(v.version);
  const chips: [string, string][] = [];
  if (running) chips.push(["ok", "Running"]);
  if (v.tags.includes("latest")) chips.push(["", "Latest"]);
  if (v.tags.includes("stable")) chips.push(["ok", "Stable"]);
  if (failed) chips.push(["bad", "Failed to start"]);
  if (running) return { chips, action: null, why: "" };
  if (isAppliance(u) && !selfUpdates(u)) return { chips, action: "commands", why: "" };
  if (!u.updater.connected || !u.updater.manages) return { chips, action: null, why: "not available" };
  return { chips, action: cmpVer(v.version, u.running.version) > 0 ? "update" : "rollback", why: "" };
}

/** The hours auto-update may install in: any time, or one hour of the day in the server's time zone. */
export const HOURS: { value: string; text: string }[] = [{ value: "", text: "any time" }, ...Array.from({ length: 24 }, (_, h) => ({ value: String(h), text: `${String(h).padStart(2, "0")}:00` }))];

export const serverNow = (t: UpdatesStatus["serverTime"]): string => `${String(t.hour).padStart(2, "0")}:${String(t.minute).padStart(2, "0")}${t.zone ? ` (${t.zone})` : ""}`;

/** What the updater is doing, or why updates from this page cannot run (FTR's "not started by the launcher" callout). */
export function updaterCallout(updater: UpdaterState, installer?: { commandTemplate: string } | null): string {
  if (!updater.connected && installer)
    return "This installation was made with the installer image, so it is updated by running that image again (settings, keys and data are kept): use the command below on the machine that runs Hawk AI.";
  if (!updater.connected)
    return "The updater is not running, so versions are listed here but cannot be installed from this page. It runs with the published images: set HAWK_RELEASE in deploy/.env (latest, stable or a version) and run sudo deploy/install.sh again.";
  if (!updater.manages) return `The updater cannot update this installation: ${updater.heartbeat?.engineError || "it does not look after Hawk AI's services yet."}`;
  return "";
}

/** The overlay while the updater (or the one container's self-update) works (FTR's waitForRestart). */
export const SWITCHING_TEXT =
  "A backup is taken first. Hawk AI stops for the few seconds the new version takes to start, and this page reloads on it by itself. If it does not come up within 150 s, the version before is put back by itself, with its data.";

/** The newest version on the channel the page follows, and whether it is newer than what runs (FTR's `avail`). */
export function available(u: Pick<UpdatesStatus, "latest" | "running" | "failed">): PublishedVersion | null {
  const v = u.latest;
  return v && cmpVer(v.version, u.running.version) > 0 && !u.failed.includes(v.version) ? v : null;
}

/** The files that differ, as FTR lists them under Software integrity. */
export function changedFiles(i: Integrity): string {
  if (!i.files || i.files.ok) return "";
  return [...i.files.changed.map((f) => `changed ${f}`), ...i.files.missing.map((f) => `missing ${f}`), ...i.files.extra.map((f) => `added ${f}`)].slice(0, 8).join(" · ");
}

/** The notice owners and admins see at the top of every page (CxMissionZero: an alert when they sign in). */
export function integrityNoticeText(notice: { state: IntegrityState; summary: string } | null): string {
  if (!notice) return "";
  return `Software integrity: ${INTEG[notice.state]?.[1] ?? notice.state}. ${notice.summary}`;
}

/** The installer image's command for a version (Settings → Updates, installer installs). */
export const installerCommand = (i: { commandTemplate: string }, tag: string): string => i.commandTemplate.split("{tag}").join(tag);

/** How often the page asks again while Hawk AI is (re)starting. */
export const STARTING_RETRY_MS = 5000;

/**
 * The page could not be read because Hawk AI is (re)starting: its proxy answers 502, 503 or 504 while the API comes up,
 * or nothing answers yet (a network error). Then the page says so and tries again by itself, rather than showing the
 * bare error.
 */
export function isStartingUp(error: unknown): boolean {
  if (error instanceof TypeError) return true;
  const status = error && typeof error === "object" ? (error as { status?: unknown }).status : undefined;
  return status === 0 || status === 502 || status === 503 || status === 504;
}
