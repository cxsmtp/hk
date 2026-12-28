/**
 * The Evidence page's filter, from its address: the notifications and the Overview link to
 * /evidence?finding_id=… (one finding's evidence), ?ids=a,b (named nodes) or ?correlation_id=… (one event's nodes),
 * so what they announce is what the page lists.
 */
export type EvidenceFilter = {
  finding_id?: string;
  ids?: string[];
  correlation_id?: string;
};

const MAX_IDS = 100;

function clean(value: string | null | undefined, max = 256): string | undefined {
  const text = String(value ?? "").trim();
  return text && text.length <= max ? text : undefined;
}

export function parseEvidenceFilter(search: string | null | undefined): EvidenceFilter {
  const params = new URLSearchParams(String(search ?? "").replace(/^\?/, ""));
  const filter: EvidenceFilter = {};
  const finding = clean(params.get("finding_id"), 128);
  if (finding) filter.finding_id = finding;
  const ids = String(params.get("ids") ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter((item, index, all) => item && item.length <= 128 && all.indexOf(item) === index)
    .slice(0, MAX_IDS);
  if (ids.length) filter.ids = ids;
  const correlation = clean(params.get("correlation_id"));
  if (correlation) filter.correlation_id = correlation;
  return filter;
}

export function evidenceQuery(filter: EvidenceFilter, page = 1, pageSize = 50): string {
  const query = new URLSearchParams();
  query.set("page", String(Math.max(1, Math.floor(page))));
  query.set("page_size", String(Math.max(1, Math.min(200, Math.floor(pageSize)))));
  if (filter.finding_id) query.set("finding_id", filter.finding_id);
  if (filter.ids?.length) query.set("ids", filter.ids.slice(0, MAX_IDS).join(","));
  if (filter.correlation_id) query.set("correlation_id", filter.correlation_id);
  return query.toString();
}

export function hasEvidenceFilter(filter: EvidenceFilter): boolean {
  return Boolean(filter.finding_id || filter.ids?.length || filter.correlation_id);
}

export function describeEvidenceFilter(filter: EvidenceFilter): string {
  const parts: string[] = [];
  if (filter.finding_id) parts.push(`finding ${filter.finding_id}`);
  if (filter.ids?.length) parts.push(filter.ids.length === 1 ? "one evidence node" : `${filter.ids.length} evidence nodes`);
  if (filter.correlation_id) parts.push(`event ${filter.correlation_id}`);
  return parts.length ? `Showing the evidence for ${parts.join(", ")}.` : "";
}

/** Where a node's own record lives: its finding, else its action trace, else nothing. */
export function evidenceNodeLinks(payload: Record<string, unknown> | undefined | null): Array<{ label: string; href: string }> {
  const data = payload && typeof payload === "object" ? payload : {};
  const text = (key: string) => {
    const value = (data as Record<string, unknown>)[key];
    return typeof value === "string" && value.trim() && value.length <= 128 ? value.trim() : "";
  };
  const links: Array<{ label: string; href: string }> = [];
  const finding = text("finding_id");
  if (finding) links.push({ label: "Open finding", href: `/discovery/findings/${encodeURIComponent(finding)}` });
  const action = text("ai_action_id") || text("action_id");
  if (action) links.push({ label: "Open action trace", href: `/runtime-intelligence/action-trace/${encodeURIComponent(action)}` });
  return links;
}

/** The message for a failed evidence load: the API's own reason (permission, licence, not found), never a guess. */
export function evidenceLoadError(error: unknown): string {
  const status = typeof error === "object" && error && "status" in error ? Number((error as { status: unknown }).status) : 0;
  if (status === 403) return "Your role cannot see evidence (the Evidence → See evidence permission). Ask an administrator.";
  if (status === 404) return "That finding or evidence node no longer exists in this workspace.";
  const message = error instanceof Error ? error.message : "";
  return message ? `Evidence could not be loaded: ${message}` : "Evidence could not be loaded.";
}

/** The full evidence ledger (the unfiltered list, the graph) and the auditor are Govern; opening linked evidence is core. */
export const GOVERN_LEDGER_TEXT =
  "The full evidence ledger is part of Govern, which this licence does not include. Open evidence from a finding or a notification to see what is linked to it.";

export function canListAllEvidence(govern: boolean, filter: EvidenceFilter): boolean {
  return govern || hasEvidenceFilter(filter);
}

export type EvidenceWorkspaceLink = { href: string; label: string; description: string };

export function evidenceWorkspaceLinks(govern: boolean): EvidenceWorkspaceLink[] {
  const links: EvidenceWorkspaceLink[] = [];
  if (govern) {
    links.push(
      { href: "/auditor", label: "Automated auditor", description: "Review control posture and export evidence packs." },
      { href: "/auditor/conflicts", label: "Resolve conflicts", description: "Handle contradictions in evidence and assertions." },
    );
  }
  links.push({ href: "/runtime-intelligence/activity-map", label: "Action traces", description: "Follow evidence back to the observed execution path." });
  return links;
}
