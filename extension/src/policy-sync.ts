import { normalizeAccountPolicy, type AccountPolicy } from "./account-identity";
import type { BrowserRedactionPolicy } from "./redaction";
import { buildBlockedSiteRules, managedRuleIds } from "./blocked-site-rules";
import { installConnectorRules, normalizeAiConnectorPolicy, type AiConnectorPolicy } from "./ai-connector-guard";
import { resolveConnectorCatalogue } from "./catalogue/connector-catalogue";
import { safeKeywordList, safePatternList } from "./catalogue/pattern-safety";
import { applyExtensionLicence, type ExtensionLicence } from "./licence-state";
import { maybeRequestExtensionUpdate } from "./update-nudge";
export type PlatformMode = "discovery" | "enforce";
/**
 * What Hawk does when it finds something: Monitor records only (never blocks, masks or warns), Mask replaces
 * confidential data with placeholders and lets the prompt go (anything else is a warning), Block enforces every rule.
 * Company-wide, overridable per AI app (app_protection_modes). platform_mode is the old two-value form the rest of
 * the extension still reads: "enforce" only in Block.
 */
export type ProtectionMode = "monitor" | "mask" | "block";
export type AppProtectionOverride = { app: string; label: string; mode: ProtectionMode; domains: string[] };
export type UnknownDomainBehavior = "discover" | "warn" | "block";
export type BrowserType = "chrome" | "edge" | "brave";
export type BrowserAutomationMode = "monitor" | "warn" | "block";
export type BrowserAutomationSource =
  | "browser_visible"
  | "extension_marker"
  | "agentic_browser_marker"
  | "scripted_input"
  | "rapid_navigation"
  | "automated_click_cadence"
  | "suspected_local_agent"
  | "unknown";
export type BrowserAutomationAction =
  | "page_view"
  | "search"
  | "scroll"
  | "navigate"
  | "read_content"
  | "form_fill"
  | "copy_content"
  | "download_file"
  | "open_external_link"
  | "submit_form"
  | "upload_file"
  | "add_to_cart"
  | "checkout"
  | "purchase_now"
  | "payment_submit"
  | "send_message"
  | "send_email"
  | "delete_item"
  | "change_settings"
  | "invite_user"
  | "create_api_key"
  | "access_admin_console"
  | "access_payment_page"
  | "access_credentials_page"
  | "credential_submit";

export type BrowserAutomationPolicy = {
  policy_id: string;
  name: string;
  category: "BROWSER_AUTOMATION_CONTROL";
  mode: BrowserAutomationMode;
  enabled: boolean;
  scope: {
    users: string[];
    groups: string[];
    tenant_id: string;
    surfaces: string[];
    source_vendors: string[];
    agentic_browser_assets: string[];
    domains_allowlist: string[];
    domains_blocklist: string[];
    url_patterns_allowlist: string[];
    url_patterns_blocklist: string[];
  };
  automation: {
    detection_required: boolean;
    confidence_threshold: number;
    sources: BrowserAutomationSource[];
  };
  allowed_actions: BrowserAutomationAction[];
  blocked_actions: BrowserAutomationAction[];
  action_overrides: Array<{
    name?: string;
    domain?: string;
    domains?: string[];
    allowed_actions: BrowserAutomationAction[];
    blocked_actions: BrowserAutomationAction[];
  }>;
  decisions: {
    on_allowed_browsing: "allow" | "warn" | "block";
    on_automation_detected: "allow" | "warn" | "block";
    on_blocked_domain: "allow" | "warn" | "block";
    on_disallowed_domain: "allow" | "warn" | "block";
    on_blocked_action: "allow" | "warn" | "block";
    on_scope_violation: "allow" | "warn" | "block";
    on_unknown_automation_source: "allow" | "warn" | "block";
    on_sensitive_data_or_secret: "allow" | "warn" | "block";
  };
};

export type InteractionRules = {
  input_checks_enabled: boolean;
  output_checks_enabled: boolean;
  sensitive_patterns: string[];
  blocked_keywords: string[];
  high_risk_terms: string[];
  hold_for_backend_on_ambiguous: boolean;
  backend_allow_confirmation_enabled: boolean;
  /** Budget (ms) for the server confirmation of a prompt or paste; on timeout enforce mode blocks. */
  backend_confirmation_timeout_ms?: number;
  /** Budget (ms) for the server check of file content (text extraction / OCR); on timeout enforce mode blocks. */
  file_confirmation_timeout_ms?: number;
  /** What to do with an image or PDF whose text the server could not read (default warn). */
  unknown_content_action?: "allow" | "warn" | "block";
  /** Redact-and-send: scoped policy rules with decision "redact" for the browser (empty domains: every AI app). */
  redaction?: BrowserRedactionPolicy;
  /** Hold-back of AI replies on the page (Mask and Block mode): hidden until checked. On unless the server turns it off. */
  output_hold_back?: OutputHoldBackPolicy;
};

export type OutputHoldBackPolicy = {
  enabled: boolean;
  /** Longest a reply that is still being written stays hidden before it is checked as it stands. */
  max_hold_ms: number;
};

export const DEFAULT_OUTPUT_MAX_HOLD_MS = 120_000;
const MIN_OUTPUT_MAX_HOLD_MS = 5_000;
const MAX_OUTPUT_MAX_HOLD_MS = 600_000;

export function normalizeOutputHoldBack(value: unknown): OutputHoldBackPolicy {
  const raw = value && typeof value === "object" ? (value as Record<string, unknown>) : {};
  const requested = Number(raw.max_hold_ms);
  return {
    // Fail safe: anything but an explicit false keeps hold-back on.
    enabled: raw.enabled !== false,
    max_hold_ms: Number.isFinite(requested)
      ? Math.min(MAX_OUTPUT_MAX_HOLD_MS, Math.max(MIN_OUTPUT_MAX_HOLD_MS, Math.round(requested)))
      : DEFAULT_OUTPUT_MAX_HOLD_MS,
  };
}

/**
 * How AI replies on this page are held back: null in Monitor (never hidden) or when the server turned hold-back off;
 * otherwise whether a reply with a finding is blocked whole (Block) or masked and shown (Mask).
 */
export function outputHoldBackFor(policy: ExtensionPolicy): { block: boolean; maxHoldMs: number } | null {
  if (!masksAiResponsesOnPage(policy)) return null;
  const hold = normalizeOutputHoldBack(policy.interaction_rules?.output_hold_back);
  if (!hold.enabled) return null;
  return { block: policyProtectionMode(policy) === "block", maxHoldMs: hold.max_hold_ms };
}

export type IntentAwareActionControlPolicy = {
  policy_id: string;
  schema_version: string;
  name: string;
  category: "INTENT_AWARE_AI_ACTION_CONTROL";
  mode: "monitor" | "shadow" | "warn" | "block";
  enabled: boolean;
  scope: {
    users: string[];
    groups: string[];
    surfaces: string[];
    applications: string[];
    domains: string[];
    destination_trust_levels: string[];
  };
  allowed_intents: string[];
  blocked_intents: string[];
  intent_action_rules: Array<Record<string, unknown>>;
  copy_export_rules: Array<{
    output_contains: string[];
    output_sensitivity_threshold: string;
    action: "copy_output" | "download_output" | "export_output" | "share_output";
    decision: "allow" | "warn" | "block";
  }>;
  alignment_rules: Array<Record<string, unknown>>;
};

export type ExtensionPolicy = {
  tenant_id: string;
  platform_mode: PlatformMode;
  /** Monitor / Mask / Block: company-wide from the server; after policyForHost, the mode of this page's app. */
  protection_mode?: ProtectionMode;
  /** Per-app overrides of the company-wide mode, with the sites each covers. */
  app_protection_modes?: AppProtectionOverride[];
  /** Sites of the apps blocked entirely (already on blocked_domains). */
  blocked_app_domains?: string[];
  policy_version: string;
  approved_domains: string[];
  blocked_domains: string[];
  warn_domains: string[];
  critical_domains: string[];
  unknown_domain_behavior: UnknownDomainBehavior;
  interaction_rules: InteractionRules;
  browser_automation_control: BrowserAutomationPolicy;
  intent_aware_action_control: IntentAwareActionControlPolicy;
  // Discovery list from the server's canonical AI catalogue (suffix-matched domains) and keyword hints.
  ai_domains?: string[];
  ai_domain_hints?: string[];
  /** Personal vs corporate AI accounts (corporate domains, allowed workspaces, per-app action). */
  account_policy?: AccountPolicy;
  /** The organisational AI use notice appended to prompts on AI chat sites (organisation name already in the text). */
  ai_use_notice?: AiUseNoticePolicy;
  /** The AI site catalogue (data, validated in catalogue/site-catalogue.ts when used). */
  site_profiles_version?: string;
  site_profiles?: unknown[];
  site_profiles_disabled?: unknown[];
  /** Detection patterns and word lists (data, validated in catalogue/detection-catalogue.ts when used). */
  detection_patterns_version?: string;
  detection_patterns?: Record<string, unknown>;
  /** AI connector connections: allow / warn / block per data source and AI app (ai-connector-guard.ts). */
  ai_connector_policy?: AiConnectorPolicy;
  /** How a consent to connect a data source to an AI app is recognised (catalogue/connector-catalogue.ts). */
  connector_catalogue_version?: string;
  connector_catalogue?: Record<string, unknown>;
  /** The licence for the signed-in person (licence-state.ts): licensed, or the organisation's licence is full; inert when the licence leaves out browser protection. */
  licence?: ExtensionLicence;
};

/** The catalogue part of a policy sync, or of the public GET /downloads/extension-catalogue. */
export type CatalogueData = {
  site_profiles_version?: string;
  site_profiles?: unknown[];
  /** app_ids the administrator turned off (their pages use the generic profile). */
  site_profiles_disabled?: unknown[];
  detection_patterns_version?: string;
  detection_patterns?: Record<string, unknown>;
  connector_catalogue_version?: string;
  connector_catalogue?: Record<string, unknown>;
  /** "policy" (signed-in policy sync) or "public" (the server's public catalogue, no sign-in). */
  source?: "policy" | "public";
  fetched_at?: string;
};

export type AiUseNoticePolicy = { enabled: boolean; text: string };

export function normalizeAiUseNotice(value: unknown): AiUseNoticePolicy {
  const raw = (value && typeof value === "object" ? value : {}) as Record<string, unknown>;
  const text = String(raw.text || "").replace(/\r\n/g, "\n").trim();
  return { enabled: Boolean(raw.enabled) && Boolean(text), text };
}

const PROTECTION_MODES: ProtectionMode[] = ["monitor", "mask", "block"];

/**
 * monitor / mask / block from the value, else from the old platform_mode (enforce is Block, discovery is Monitor).
 * With neither, Monitor: a fresh installation records only.
 */
export function normalizeProtectionMode(value: unknown, legacyPlatformMode?: unknown): ProtectionMode {
  const raw = String(value || "").trim().toLowerCase();
  if ((PROTECTION_MODES as string[]).includes(raw)) return raw as ProtectionMode;
  if (raw === "enforce") return "block";
  if (raw === "discovery") return "monitor";
  const legacy = String(legacyPlatformMode || "").trim().toLowerCase();
  if (legacy === "enforce") return "block";
  return "monitor";
}

/** The policy's protection mode (an old policy without one: enforce is Block, anything else Monitor). */
export function policyProtectionMode(policy: Pick<ExtensionPolicy, "protection_mode" | "platform_mode"> | null | undefined): ProtectionMode {
  return normalizeProtectionMode(policy?.protection_mode, policy?.platform_mode);
}

export function legacyPlatformModeFor(mode: ProtectionMode): PlatformMode {
  return mode === "block" ? "enforce" : "discovery";
}

function normalizeAppOverrides(value: unknown): AppProtectionOverride[] {
  if (!Array.isArray(value)) return [];
  const out: AppProtectionOverride[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const raw = item as Record<string, unknown>;
    const mode = String(raw.mode || "").trim().toLowerCase();
    if (!(PROTECTION_MODES as string[]).includes(mode)) continue;
    const domains = Array.isArray(raw.domains)
      ? Array.from(new Set(raw.domains.map((entry) => normalizeDomain(String(entry || ""))).filter(Boolean)))
      : [];
    if (!domains.length) continue;
    out.push({ app: String(raw.app || domains[0]), label: String(raw.label || raw.app || domains[0]), mode: mode as ProtectionMode, domains });
  }
  return out;
}

/** The protection mode on a site: its app's own mode when the policy overrides it, else the company-wide one. */
export function protectionModeForHost(policy: ExtensionPolicy, host: string): ProtectionMode {
  const company = normalizeProtectionMode(policy.protection_mode, policy.platform_mode);
  const target = normalizeDomain(host);
  let best: AppProtectionOverride | null = null;
  let bestLength = -1;
  for (const override of policy.app_protection_modes || []) {
    for (const domain of override.domains) {
      if (domainMatches(target, domain) && domain.length > bestLength) {
        best = override;
        bestLength = domain.length;
      }
    }
  }
  return best ? best.mode : company;
}

/**
 * The policy as it applies on this page: protection_mode is the page's app mode and platform_mode its two-value form
 * (so every "enforce" check in the extension follows the app's mode). Mask turns redaction on for the page.
 */
export function policyForHost(policy: ExtensionPolicy, host: string): ExtensionPolicy {
  const mode = protectionModeForHost(policy, host);
  const redaction = policy.interaction_rules?.redaction || { enabled: false, domains: [] };
  return {
    ...policy,
    protection_mode: mode,
    platform_mode: legacyPlatformModeFor(mode),
    interaction_rules: {
      ...policy.interaction_rules,
      redaction: mode === "mask" ? { enabled: true, domains: [] } : redaction,
    },
  };
}

/**
 * Reasons and signals of a block that Mask keeps: an attack on the model (prompt injection, jailbreak, a decomposed
 * prompt, injected tool output), a topic policy, a blocked keyword or site. Mask only cures findings about the data
 * itself (app/services/platform_mode_service.py on the server); a "_suspected" signal alone is not one of these.
 */
const MASK_KEEPS_BLOCK_MARKERS = [
  "prompt_injection",
  "jailbreak",
  "prompt_decomposition",
  "tool_output_injection",
  "prompt_risk_forced_block",
  "topic:",
  "blocked_keyword",
  "domain_blocked",
] as const;

export function maskKeepsBlock(signals: Iterable<string | null | undefined>): boolean {
  for (const raw of signals) {
    const value = String(raw || "").trim().toLowerCase();
    if (!value || value.endsWith("_suspected")) continue;
    if (MASK_KEEPS_BLOCK_MARKERS.some((marker) => value.includes(marker))) return true;
  }
  return false;
}

/**
 * What the person gets for a prompt or text decision under the mode: Monitor allows (the caller records what would
 * have happened), Mask turns a block for data into a warning (a block for sensitive values is masked before this) but
 * keeps a block whose reasons or signals show an attack, a topic, a blocked keyword or site (maskKeepsBlock), Block
 * leaves it. Files use fileDecisionUnderMode: a file cannot be masked, so Mask keeps a file block.
 */
export function decisionUnderMode<T extends string>(
  policy: Pick<ExtensionPolicy, "protection_mode" | "platform_mode">,
  decision: T,
  signals: Iterable<string | null | undefined> = [],
): T | "allow" | "warn" {
  const normalized = policyProtectionMode(policy);
  if (normalized === "monitor") return "allow";
  if (normalized === "mask" && decision === "block" && maskKeepsBlock(signals)) return decision;
  if (normalized === "mask" && (decision === "block" || decision === "require_justification")) return "warn";
  return decision;
}

/**
 * Whether files (file picker, drop, paste) are held and checked before the page gets them: in Mask and Block mode.
 * A file cannot be masked, so Mask holds files exactly as Block does; Monitor lets them go and records them.
 */
export function fileUploadsEnforced(policy: Pick<ExtensionPolicy, "protection_mode" | "platform_mode">): boolean {
  if (String(policy.platform_mode || "").trim().toLowerCase() === "enforce") return true;
  return policyProtectionMode(policy) !== "monitor";
}

/**
 * What the person gets for a file decision under the mode: Monitor allows (and records); Mask and Block keep the
 * decision, because a file cannot be masked: a block stays a block and a justification stays a justification.
 */
export function fileDecisionUnderMode<T extends string>(
  policy: Pick<ExtensionPolicy, "protection_mode" | "platform_mode">,
  decision: T,
): T | "allow" {
  return policyProtectionMode(policy) === "monitor" ? "allow" : decision;
}

/** The banner text for a file that Mask mode stopped: it says why masking did not help. */
export const MASK_MODE_FILE_BLOCK_MESSAGE = "This file contains sensitive data and can't be masked, so it was not uploaded.";

export const DEFAULT_CONFIRMATION_BUDGET_MS = 1500;
export const DEFAULT_FILE_CONFIRMATION_BUDGET_MS = 2500;

function clampBudgetMs(value: unknown, fallback: number): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return Math.max(200, Math.min(10_000, Math.round(parsed)));
}

function normalizeUnknownContentAction(value: unknown): "allow" | "warn" | "block" {
  const raw = String(value || "").trim().toLowerCase();
  return raw === "allow" || raw === "block" ? raw : "warn";
}

/**
 * Enforce mode confirms prompts, pastes and file content with the server detectors (source code, custom
 * dictionaries, exact data match, OCR) before they go out, even when the local checks pass. Discovery never waits.
 */
export function serverConfirmationRequired(policy: ExtensionPolicy): boolean {
  return String(policy.platform_mode || "").toLowerCase() === "enforce"
    && Boolean(policy.interaction_rules?.backend_allow_confirmation_enabled);
}

/**
 * What a prompt does when the Hawk AI server cannot be reached to check it:
 * - "block": enforce (Block) mode holds it back until the check succeeds;
 * - "mask_locally": Mask mode masks it with the built-in detectors, or holds it back when there is nothing it can
 *   mask, instead of sending it unchecked;
 * - "allow": Monitor mode lets it go and records it (unchanged).
 */
export type ServerUnavailableFallback = "block" | "mask_locally" | "allow";

export function serverUnavailableFallback(
  policy: Pick<ExtensionPolicy, "protection_mode" | "platform_mode">,
): ServerUnavailableFallback {
  if (String(policy.platform_mode || "").trim().toLowerCase() === "enforce") return "block";
  return policyProtectionMode(policy) === "mask" ? "mask_locally" : "allow";
}

/** AI answers are masked on the page in Block and Mask mode; Monitor mode only reports what it saw. */
export function masksAiResponsesOnPage(policy: Pick<ExtensionPolicy, "protection_mode" | "platform_mode">): boolean {
  if (String(policy.platform_mode || "").trim().toLowerCase() === "enforce") return true;
  return policyProtectionMode(policy) !== "monitor";
}

export function serverConfirmationBudgetMs(policy: ExtensionPolicy): number {
  return clampBudgetMs(policy.interaction_rules?.backend_confirmation_timeout_ms, DEFAULT_CONFIRMATION_BUDGET_MS);
}

export function fileConfirmationBudgetMs(policy: ExtensionPolicy): number {
  return Math.max(
    serverConfirmationBudgetMs(policy),
    clampBudgetMs(policy.interaction_rules?.file_confirmation_timeout_ms, DEFAULT_FILE_CONFIRMATION_BUDGET_MS),
  );
}

export function unknownContentAction(policy: ExtensionPolicy): "allow" | "warn" | "block" {
  return normalizeUnknownContentAction(policy.interaction_rules?.unknown_content_action);
}

function normalizeRedactionPolicy(value: unknown): BrowserRedactionPolicy {
  const raw = (value && typeof value === "object" ? value : {}) as Record<string, unknown>;
  return {
    enabled: Boolean(raw.enabled),
    domains: Array.isArray(raw.domains)
      ? raw.domains.map((item) => String(item || "").trim().toLowerCase().replace(/^www\./, "")).filter(Boolean)
      : [],
  };
}

function normalizePolicyPayload(payload: ExtensionPolicy): ExtensionPolicy {
  const rules = payload?.interaction_rules || ({} as Partial<InteractionRules>);
  const browserPolicy = payload?.browser_automation_control || ({} as Partial<BrowserAutomationPolicy>);
  const intentPolicy = payload?.intent_aware_action_control || ({} as Partial<IntentAwareActionControlPolicy>);
  const scope = (browserPolicy.scope || {}) as Partial<BrowserAutomationPolicy["scope"]>;
  const automation = (
    browserPolicy.automation
    || ((browserPolicy as unknown as { automation_detection?: Partial<BrowserAutomationPolicy["automation"]> }).automation_detection || {})
  ) as Partial<BrowserAutomationPolicy["automation"]>;
  const decisions = (browserPolicy.decisions || {}) as Partial<BrowserAutomationPolicy["decisions"]>;
  const normalizeActionList = (values: unknown): BrowserAutomationAction[] =>
    Array.from(new Set(Array.isArray(values) ? values.map((item) => String(item || "").trim()).filter(Boolean) : []))
      .filter(Boolean) as BrowserAutomationAction[];

  // The licence for the signed-in person (licence-state.ts): inert without the browser module, AI sites blocked when full.
  return applyExtensionLicence({
    ...payload,
    approved_domains: Array.isArray(payload?.approved_domains) ? payload.approved_domains : [],
    blocked_domains: sanitizeBlockedDomains(Array.isArray(payload?.blocked_domains) ? payload.blocked_domains : []),
    warn_domains: Array.isArray(payload?.warn_domains) ? payload.warn_domains : [],
    critical_domains: sanitizeBlockedDomains(Array.isArray(payload?.critical_domains) ? payload.critical_domains : []),
    ai_domains: Array.isArray(payload?.ai_domains)
      ? Array.from(new Set(payload.ai_domains.map((item) => normalizeDomain(String(item || ""))).filter(Boolean)))
      : [],
    ai_domain_hints: Array.isArray(payload?.ai_domain_hints)
      ? Array.from(new Set(payload.ai_domain_hints.map((item) => String(item || "").trim().toLowerCase()).filter(Boolean)))
      : [],
    interaction_rules: {
      input_checks_enabled: Boolean(rules.input_checks_enabled),
      output_checks_enabled: Boolean(rules.output_checks_enabled),
      // Tenant patterns and keywords are data: limited in count and length, and a pattern that could backtrack
      // catastrophically (or does not compile) is left out (catalogue/pattern-safety.ts).
      sensitive_patterns: safePatternList(rules.sensitive_patterns),
      blocked_keywords: safeKeywordList(rules.blocked_keywords),
      high_risk_terms: safeKeywordList(rules.high_risk_terms),
      hold_for_backend_on_ambiguous: Boolean(rules.hold_for_backend_on_ambiguous),
      backend_allow_confirmation_enabled: Boolean((rules as any).backend_allow_confirmation_enabled),
      backend_confirmation_timeout_ms: clampBudgetMs((rules as any).backend_confirmation_timeout_ms, DEFAULT_CONFIRMATION_BUDGET_MS),
      file_confirmation_timeout_ms: clampBudgetMs((rules as any).file_confirmation_timeout_ms, DEFAULT_FILE_CONFIRMATION_BUDGET_MS),
      unknown_content_action: normalizeUnknownContentAction((rules as any).unknown_content_action),
      redaction: normalizeRedactionPolicy((rules as any).redaction),
      output_hold_back: normalizeOutputHoldBack((rules as any).output_hold_back),
    },
    protection_mode: normalizeProtectionMode((payload as any)?.protection_mode, payload?.platform_mode),
    app_protection_modes: normalizeAppOverrides((payload as any)?.app_protection_modes),
    blocked_app_domains: sanitizeBlockedDomains(Array.isArray((payload as any)?.blocked_app_domains) ? (payload as any).blocked_app_domains : []),
    account_policy: normalizeAccountPolicy((payload as any)?.account_policy),
    ai_use_notice: normalizeAiUseNotice((payload as any)?.ai_use_notice),
    ai_connector_policy: normalizeAiConnectorPolicy((payload as any)?.ai_connector_policy),
    browser_automation_control: {
      policy_id: String(browserPolicy.policy_id || "browser_automation_control_default"),
      name: String(browserPolicy.name || "Browser Automation Control"),
      category: "BROWSER_AUTOMATION_CONTROL",
      mode: (["monitor", "warn", "block"].includes(String(browserPolicy.mode || "").toLowerCase())
        ? String(browserPolicy.mode).toLowerCase()
        : "warn") as BrowserAutomationMode,
      enabled: Boolean(browserPolicy.enabled ?? true),
      scope: {
        users: Array.isArray(scope.users) ? scope.users.map((item) => String(item || "").trim()).filter(Boolean) : [],
        groups: Array.isArray(scope.groups) ? scope.groups.map((item) => String(item || "").trim()).filter(Boolean) : [],
        tenant_id: String(scope.tenant_id || payload?.tenant_id || ""),
        surfaces: Array.isArray(scope.surfaces) && scope.surfaces.length
          ? scope.surfaces.map((item) => String(item || "").trim()).filter(Boolean)
          : ["browser_extension"],
        source_vendors: Array.isArray(scope.source_vendors)
          ? scope.source_vendors.map((item) => String(item || "").trim()).filter(Boolean)
          : [],
        agentic_browser_assets: Array.isArray(scope.agentic_browser_assets)
          ? scope.agentic_browser_assets.map((item) => String(item || "").trim()).filter(Boolean)
          : [],
        domains_allowlist: Array.isArray(scope.domains_allowlist)
          ? scope.domains_allowlist.map((item) => normalizeDomain(String(item || ""))).filter(Boolean)
          : [],
        domains_blocklist: sanitizeBlockedDomains(
          Array.isArray(scope.domains_blocklist)
            ? scope.domains_blocklist.map((item) => normalizeDomain(String(item || ""))).filter(Boolean)
            : [],
        ),
        url_patterns_allowlist: Array.isArray(scope.url_patterns_allowlist)
          ? scope.url_patterns_allowlist.map((item) => String(item || "").trim()).filter(Boolean)
          : [],
        url_patterns_blocklist: Array.isArray(scope.url_patterns_blocklist)
          ? scope.url_patterns_blocklist.map((item) => String(item || "").trim()).filter(Boolean)
          : [],
      },
      automation: {
        detection_required: Boolean(automation.detection_required ?? true),
        confidence_threshold: Math.max(0, Math.min(1, Number(automation.confidence_threshold ?? 0.6))),
        sources: Array.from(
          new Set(
            (
              Array.isArray(automation.sources)
                ? automation.sources
                : [
                    "browser_visible",
                    "extension_marker",
                    "agentic_browser_marker",
                    "scripted_input",
                    "rapid_navigation",
                    "automated_click_cadence",
                    "suspected_local_agent",
                    "unknown",
                  ]
            )
              .map((item) => String(item || "").trim())
              .filter(Boolean)
          )
        ) as BrowserAutomationSource[],
      },
      allowed_actions: normalizeActionList(browserPolicy.allowed_actions),
      blocked_actions: normalizeActionList(browserPolicy.blocked_actions),
      action_overrides: Array.isArray(browserPolicy.action_overrides)
        ? browserPolicy.action_overrides
          .map((item) => {
            const domainCandidates = Array.from(
              new Set(
                [
                  String(item?.domain || "").trim(),
                  ...(Array.isArray(item?.domains) ? item.domains.map((entry) => String(entry || "").trim()) : []),
                ]
                  .map((value) => normalizeDomain(value))
                  .filter(Boolean)
              )
            );
            if (!domainCandidates.length) return null;
            return {
              name: String(item?.name || "").trim() || undefined,
              domain: domainCandidates[0],
              domains: domainCandidates,
              allowed_actions: normalizeActionList(item?.allowed_actions),
              blocked_actions: normalizeActionList(item?.blocked_actions),
            };
          })
          .filter((item): item is NonNullable<typeof item> => Boolean(item))
        : [],
      decisions: {
        on_allowed_browsing: (String(decisions.on_allowed_browsing || "allow").toLowerCase() as "allow" | "warn" | "block"),
        on_automation_detected: (String(decisions.on_automation_detected || "warn").toLowerCase() as "allow" | "warn" | "block"),
        on_blocked_domain: (String(decisions.on_blocked_domain || "block").toLowerCase() as "allow" | "warn" | "block"),
        on_disallowed_domain: (String(decisions.on_disallowed_domain || "warn").toLowerCase() as "allow" | "warn" | "block"),
        on_blocked_action: (String(decisions.on_blocked_action || "block").toLowerCase() as "allow" | "warn" | "block"),
        on_scope_violation: (String(decisions.on_scope_violation || "block").toLowerCase() as "allow" | "warn" | "block"),
        on_unknown_automation_source: (String(decisions.on_unknown_automation_source || "warn").toLowerCase() as "allow" | "warn" | "block"),
        on_sensitive_data_or_secret: (String(decisions.on_sensitive_data_or_secret || "block").toLowerCase() as "allow" | "warn" | "block"),
      },
    },
    intent_aware_action_control: {
      policy_id: String(intentPolicy.policy_id || "pilot_intent_aware_ai_action_control"),
      schema_version: String(intentPolicy.schema_version || "intent-aware-ai-action-control/v1"),
      name: String(intentPolicy.name || "Pilot Intent-Aware AI Action Control"),
      category: "INTENT_AWARE_AI_ACTION_CONTROL",
      mode: (["monitor", "shadow", "warn", "block"].includes(String(intentPolicy.mode || "").toLowerCase())
        ? String(intentPolicy.mode).toLowerCase()
        : "block") as IntentAwareActionControlPolicy["mode"],
      enabled: Boolean(intentPolicy.enabled ?? true),
      scope: {
        users: Array.isArray(intentPolicy.scope?.users) ? intentPolicy.scope.users.map(String).filter(Boolean) : [],
        groups: Array.isArray(intentPolicy.scope?.groups) ? intentPolicy.scope.groups.map(String).filter(Boolean) : [],
        surfaces: Array.isArray(intentPolicy.scope?.surfaces) && intentPolicy.scope.surfaces.length
          ? intentPolicy.scope.surfaces.map(String).filter(Boolean)
          : ["browser_extension"],
        applications: Array.isArray(intentPolicy.scope?.applications) ? intentPolicy.scope.applications.map(String).filter(Boolean) : [],
        domains: Array.isArray(intentPolicy.scope?.domains) ? intentPolicy.scope.domains.map((item) => normalizeDomain(String(item || ""))).filter(Boolean) : [],
        destination_trust_levels: Array.isArray(intentPolicy.scope?.destination_trust_levels)
          ? intentPolicy.scope.destination_trust_levels.map(String).filter(Boolean)
          : ["public", "unknown"],
      },
      allowed_intents: Array.isArray(intentPolicy.allowed_intents) ? intentPolicy.allowed_intents.map(String).filter(Boolean) : [],
      blocked_intents: Array.isArray(intentPolicy.blocked_intents) ? intentPolicy.blocked_intents.map(String).filter(Boolean) : [],
      intent_action_rules: Array.isArray(intentPolicy.intent_action_rules) ? intentPolicy.intent_action_rules : [],
      copy_export_rules: Array.isArray(intentPolicy.copy_export_rules)
        ? intentPolicy.copy_export_rules.map((rule) => ({
          output_contains: Array.isArray(rule.output_contains) ? rule.output_contains.map(String).filter(Boolean) : [],
          output_sensitivity_threshold: String(rule.output_sensitivity_threshold || "medium"),
          action: (String(rule.action || "copy_output") as IntentAwareActionControlPolicy["copy_export_rules"][number]["action"]),
          decision: (String(rule.decision || "block").toLowerCase() as "allow" | "warn" | "block"),
        }))
        : [],
      alignment_rules: Array.isArray(intentPolicy.alignment_rules) ? intentPolicy.alignment_rules : [],
    },
  }, SUPPORTED_AI_DOMAINS);
}

export type ExtensionSettings = {
  backendUrl: string;
  accessToken: string;
  refreshToken: string;
  tenantId: string;
  browser: BrowserType;
  browserProfile: string;
  authEmail: string;
  actorRole: string;
  actorDepartment: string;
  pilotHostname: string;
  pilotDeviceType: "laptop" | "desktop" | "vm";
  pilotOsVersion: string;
  enterpriseManaged: boolean;
  policyLocked: boolean;
  /**
   * Managed option block_ai_sites_when_unprotected: known AI sites are blocked until protection is active in this
   * browser (unprotected-block.ts). Only an administrator's managed policy can turn it on; default false.
   */
  blockAiSitesWhenUnprotected: boolean;
  /**
   * Where backendUrl came from: the administrator's managed policy (chrome.storage.managed api_base_url), saved in this
   * browser (options page or sign-in), the downloaded package (hawk-server.json), or the built-in default.
   */
  backendUrlSource: BackendUrlSource;
  /** Silent rollout (device-enrollment.ts): this install's device credential, when it enrolled with a managed token. */
  deviceToken?: string;
  deviceId?: string;
};

export type BackendUrlSource = "managed" | "saved" | "package" | "default";

type AuthTokensResponse = {
  access_token?: string;
  refresh_token?: string;
  selected_tenant_id?: string;
  token_type?: string;
  expires_in?: number;
  tenants?: Array<{ id?: string; role?: string; name?: string }>;
};

export type SignInResult = {
  backendUrl: string;
  tenantId: string;
  accessToken: string;
  refreshToken: string;
  tokenType: string;
  expiresIn: number;
  actorRole: string;
};

export const STORAGE_KEYS = {
  backendUrl: "backendUrl",
  accessToken: "accessToken",
  refreshToken: "refreshToken",
  tenantId: "tenantId",
  browser: "browser",
  browserProfile: "browserProfile",
  authEmail: "authEmail",
  actorRole: "actorRole",
  actorDepartment: "actorDepartment",
  pilotHostname: "pilotHostname",
  pilotDeviceType: "pilotDeviceType",
  pilotOsVersion: "pilotOsVersion",
  // Legacy-only keys: retained solely so upgrades can remove old secrets.
  authPassword: "authPassword",
  authPasswordCipher: "authPasswordCipher",
  authPasswordIv: "authPasswordIv",
  cachedPolicy: "cachedPolicy",
  lastSyncAt: "lastSyncAt",
  dynamicRuleIds: "dynamicRuleIds",
  // The latest site catalogue and detection data from the server (policy sync, or the public catalogue).
  catalogueCache: "catalogueCache",
  // Silent rollout (device-enrollment.ts): the device credential from POST /extension/enroll.
  deviceCredential: "hawkDeviceCredential",
} as const;

type AuthTokenPair = {
  accessToken: string;
  refreshToken: string;
};

export const SUPPORTED_AI_DOMAINS = [
  "chat.openai.com",
  "chatgpt.com",
  "platform.openai.com",
  "claude.ai",
  "console.anthropic.com",
  "gemini.google.com",
  "aistudio.google.com",
  "notebooklm.google.com",
  "copilot.microsoft.com",
  "m365.cloud.microsoft",
  "copilot.cloud.microsoft",
  "m365copilot.com",
  "www.m365copilot.com",
  "perplexity.ai",
  "www.perplexity.ai",
  "poe.com",
  "grok.com",
  "x.ai",
  "you.com",
  "www.you.com",
  // 0.3.39: the AI sites with their own site profile (catalogue/site-profiles.default.json) and a manifest entry.
  // HuggingChat (huggingface.co/chat), Copilot on www.bing.com/chat, Cursor (cursor.com/agents), the Groq playground
  // and OpenRouter's chat live under a path of a larger site: the manifest scopes them by path and they are not listed
  // here, so the rest of those sites is not taken for an AI app.
  "chat.deepseek.com",
  "chat.mistral.ai",
  "console.mistral.ai",
  "meta.ai",
  "www.meta.ai",
  "character.ai",
  "chat.qwen.ai",
  "kimi.com",
  "www.kimi.com",
  "kimi.moonshot.cn",
  "phind.com",
  "www.phind.com",
  "pi.ai",
  "chat.groq.com",
];

const PLATFORM_PROTECTED_DOMAINS = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "0.0.0.0",
  "host.docker.internal",
]);

let refreshAccessTokenInFlight: { key: string; promise: Promise<ExtensionSettings | null> } | null = null;
let volatileAuthTokens: AuthTokenPair = { accessToken: "", refreshToken: "" };

function normalizeDomain(raw: string): string {
  const trimmed = String(raw || "").trim().toLowerCase();
  if (!trimmed) return "";
  const candidate = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  try {
    const url = new URL(candidate);
    const host = url.hostname.toLowerCase().replace(/^www\./, "");
    return host;
  } catch {
    return trimmed.replace(/^www\./, "");
  }
}

export function domainMatches(candidate: string, expected: string): boolean {
  const c = normalizeDomain(candidate);
  const e = normalizeDomain(expected);
  if (!c || !e) return false;
  return c === e || c.endsWith(`.${e}`);
}

function isPlatformProtectedDomain(domain: string): boolean {
  const normalized = normalizeDomain(domain);
  if (!normalized) return false;
  if (PLATFORM_PROTECTED_DOMAINS.has(normalized)) return true;
  // Preserve local loopback subdomains when using local split-host setups.
  return normalized.endsWith(".localhost");
}

export function sanitizeBlockedDomains(domains: string[]): string[] {
  return Array.from(
    new Set(
      (domains || [])
        .map((value) => normalizeDomain(value))
        .filter((value) => Boolean(value) && !isPlatformProtectedDomain(value))
    )
  );
}

export function classifyDomainStatus(domain: string, policy: ExtensionPolicy): "approved" | "blocked" | "warn" | "critical" | "unknown" {
  const target = normalizeDomain(domain);
  if (!target) return "unknown";
  if (policy.critical_domains.some((value) => domainMatches(target, value))) return "critical";
  if (policy.blocked_domains.some((value) => domainMatches(target, value))) return "blocked";
  if (policy.warn_domains.some((value) => domainMatches(target, value))) return "warn";
  if (policy.approved_domains.some((value) => domainMatches(target, value))) return "approved";
  return "unknown";
}

function hasLocalStorageApi(): boolean {
  return typeof chrome !== "undefined" && !!chrome.storage?.local;
}

function hasSessionStorageApi(): boolean {
  return typeof chrome !== "undefined" && !!chrome.storage?.session;
}

function hasManagedStorageApi(): boolean {
  return typeof chrome !== "undefined" && !!chrome.storage?.managed;
}

export function normalizeBrowserType(value: unknown): BrowserType {
  const normalized = String(value || "").trim().toLowerCase();
  if (["edge", "msedge", "microsoft_edge", "microsoft-edge"].includes(normalized)) return "edge";
  if (normalized === "brave") return "brave";
  return "chrome";
}

function normalizeManagedBoolean(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value !== 0;
  const normalized = String(value || "").trim().toLowerCase();
  return ["1", "true", "yes", "on", "managed", "locked"].includes(normalized);
}

function firstManagedValue(managed: Record<string, unknown>, keys: string[]): unknown {
  for (const key of keys) {
    const value = managed[key];
    // A placeholder an administrator never filled in (__HAWK_TENANT_ID__) is no value.
    if (value !== undefined && value !== null && String(value).trim() !== "" && !/^__HAWK_[A-Z_]+__$/.test(String(value).trim())) {
      return value;
    }
  }
  return undefined;
}

export type BundledServerConfig = { backendUrl: string; fallbackBackendUrls: string[] };

let bundledServerConfigCache: Promise<BundledServerConfig | null> | null = null;

function cleanBackendUrl(value: unknown): string {
  const text = String(value || "").trim().replace(/\/+$/, "");
  return /^https?:\/\/[^\s]+$/i.test(text) ? text : "";
}

/** The server a downloaded package came from: hawk-server.json, written into the package by GET /downloads/browser-extension.zip. */
export function readBundledServerConfig(): Promise<BundledServerConfig | null> {
  if (!bundledServerConfigCache) {
    bundledServerConfigCache = (async () => {
      try {
        const getURL = (globalThis as { chrome?: { runtime?: { getURL?: (path: string) => string } } }).chrome?.runtime?.getURL;
        if (typeof getURL !== "function") return null;
        const response = await fetch(getURL("hawk-server.json"), { cache: "no-store" });
        if (!response.ok) return null;
        const body = await response.json() as { backendUrl?: unknown; fallbackBackendUrls?: unknown };
        const backendUrl = cleanBackendUrl(body.backendUrl);
        if (!backendUrl) return null;
        const fallbacks = Array.isArray(body.fallbackBackendUrls) ? body.fallbackBackendUrls.map(cleanBackendUrl).filter(Boolean) : [];
        return { backendUrl, fallbackBackendUrls: fallbacks.filter((url) => url !== backendUrl) };
      } catch {
        return null;
      }
    })();
  }
  return bundledServerConfigCache;
}

export function resetBundledServerConfigForTests(): void {
  bundledServerConfigCache = null;
}

async function readManagedSettings(): Promise<Record<string, unknown>> {
  if (!hasManagedStorageApi()) return {};
  try {
    const managed = await chrome.storage.managed.get();
    return managed && typeof managed === "object" ? managed : {};
  } catch {
    return {};
  }
}

async function readSessionTokens(): Promise<AuthTokenPair> {
  if (!hasSessionStorageApi()) {
    return hasLocalStorageApi() ? volatileAuthTokens : { accessToken: "", refreshToken: "" };
  }
  try {
    const stored = await chrome.storage.session.get([
      STORAGE_KEYS.accessToken,
      STORAGE_KEYS.refreshToken,
    ]);
    return {
      accessToken: String(stored[STORAGE_KEYS.accessToken] || ""),
      refreshToken: String(stored[STORAGE_KEYS.refreshToken] || ""),
    };
  } catch {
    return volatileAuthTokens;
  }
}

async function removeLegacyLocalTokens(): Promise<void> {
  if (!hasLocalStorageApi()) return;
  try {
    await chrome.storage.local.remove([STORAGE_KEYS.accessToken, STORAGE_KEYS.refreshToken]);
  } catch {
    // Legacy cleanup is best-effort; callers still avoid writing new tokens to local storage.
  }
}

async function scrubLegacyReusablePasswords(): Promise<void> {
  if (!hasLocalStorageApi()) return;
  try {
    await chrome.storage.local.remove([
      STORAGE_KEYS.authPassword,
      STORAGE_KEYS.authPasswordCipher,
      STORAGE_KEYS.authPasswordIv,
    ]);
  } catch {
    // Best-effort upgrade cleanup; reusable passwords are never read or written.
  }
}

async function writeSessionTokens(tokens: AuthTokenPair): Promise<void> {
  volatileAuthTokens = tokens;
  if (!hasSessionStorageApi()) return;
  await chrome.storage.session.set({
    [STORAGE_KEYS.accessToken]: tokens.accessToken,
    [STORAGE_KEYS.refreshToken]: tokens.refreshToken,
  });
}

export async function getSettings(): Promise<ExtensionSettings> {
  let stored: Record<string, unknown> = {};
  if (hasLocalStorageApi()) {
    try {
      stored = await chrome.storage.local.get([
        STORAGE_KEYS.backendUrl,
        STORAGE_KEYS.accessToken,
        STORAGE_KEYS.refreshToken,
        STORAGE_KEYS.tenantId,
        STORAGE_KEYS.browser,
        STORAGE_KEYS.browserProfile,
        STORAGE_KEYS.authEmail,
        STORAGE_KEYS.actorRole,
        STORAGE_KEYS.actorDepartment,
        STORAGE_KEYS.pilotHostname,
        STORAGE_KEYS.pilotDeviceType,
        STORAGE_KEYS.pilotOsVersion,
      ]);
    } catch {
      stored = {};
    }
  }
  const managed = await readManagedSettings();
  const enterpriseManaged = Object.keys(managed).length > 0
    || normalizeManagedBoolean(firstManagedValue(managed, ["enterprise_managed", "enterpriseManaged"]));
  const policyLocked = normalizeManagedBoolean(
    firstManagedValue(managed, ["policy_locked", "policyLocked", "settings_locked", "settingsLocked"]),
  );
  const blockAiSitesWhenUnprotected = normalizeManagedBoolean(
    firstManagedValue(managed, ["block_ai_sites_when_unprotected", "blockAiSitesWhenUnprotected"]),
  );
  let tokens = await readSessionTokens();
  const legacyTokens = {
    accessToken: String(stored[STORAGE_KEYS.accessToken] || ""),
    refreshToken: String(stored[STORAGE_KEYS.refreshToken] || ""),
  };
  if ((!tokens.accessToken || !tokens.refreshToken) && (legacyTokens.accessToken || legacyTokens.refreshToken)) {
    tokens = {
      accessToken: tokens.accessToken || legacyTokens.accessToken,
      refreshToken: tokens.refreshToken || legacyTokens.refreshToken,
    };
    await writeSessionTokens(tokens);
  }
  if (legacyTokens.accessToken || legacyTokens.refreshToken) {
    await removeLegacyLocalTokens();
  }
  await scrubLegacyReusablePasswords();
  const managedBackendUrl = firstManagedValue(managed, ["api_base_url", "apiBaseUrl", "backend_url", "backendUrl"]);
  const bundled = managedBackendUrl || stored[STORAGE_KEYS.backendUrl] ? null : await readBundledServerConfig();
  const managedTenantId = firstManagedValue(managed, ["tenant_id", "tenantId"]);
  const managedBrowser = firstManagedValue(managed, ["browser", "browser_type", "browserType"]);
  const managedBrowserProfile = firstManagedValue(managed, ["browser_profile", "browserProfile"]);
  const managedHostname = firstManagedValue(managed, ["hostname", "pilot_hostname", "pilotHostname"]);
  const managedDeviceType = firstManagedValue(managed, ["device_type", "pilot_device_type", "pilotDeviceType"]);
  const managedOsVersion = firstManagedValue(managed, ["os_version", "pilot_os_version", "pilotOsVersion"]);
  const pilotDeviceType = String(managedDeviceType || stored[STORAGE_KEYS.pilotDeviceType] || "laptop").trim().toLowerCase();
  const device = await readStoredDeviceCredential();
  const backendUrlSource: BackendUrlSource = managedBackendUrl
    ? "managed"
    : stored[STORAGE_KEYS.backendUrl]
      ? "saved"
      : bundled?.backendUrl
        ? "package"
        : "default";
  const backendUrl = String(managedBackendUrl || stored[STORAGE_KEYS.backendUrl] || bundled?.backendUrl || "http://localhost:8000").replace(/\/+$/, "");
  return {
    backendUrl,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    tenantId: String(managedTenantId || stored[STORAGE_KEYS.tenantId] || device?.tenantId || ""),
    browser: normalizeBrowserType(managedBrowser || stored[STORAGE_KEYS.browser]),
    browserProfile: String(managedBrowserProfile || stored[STORAGE_KEYS.browserProfile] || "default"),
    authEmail: String(stored[STORAGE_KEYS.authEmail] || ""),
    actorRole: String(stored[STORAGE_KEYS.actorRole] || "").trim(),
    actorDepartment: String(stored[STORAGE_KEYS.actorDepartment] || "").trim(),
    pilotHostname: String(managedHostname || stored[STORAGE_KEYS.pilotHostname] || "").trim(),
    pilotDeviceType: (["laptop", "desktop", "vm"].includes(pilotDeviceType) ? pilotDeviceType : "laptop") as "laptop" | "desktop" | "vm",
    pilotOsVersion: String(managedOsVersion || stored[STORAGE_KEYS.pilotOsVersion] || "").trim(),
    enterpriseManaged,
    policyLocked,
    blockAiSitesWhenUnprotected,
    backendUrlSource,
    ...(device && device.backendUrl === backendUrl ? { deviceToken: device.token, deviceId: device.deviceId } : {}),
  };
}

export type StoredDeviceCredential = {
  token: string;
  deviceId: string;
  tenantId: string;
  backendUrl: string;
  expiresAt?: string;
  refreshAfter?: string;
};

/** The device credential saved by device-enrollment.ts (chrome.storage.local), or null. */
export async function readStoredDeviceCredential(): Promise<StoredDeviceCredential | null> {
  if (!hasLocalStorageApi()) return null;
  try {
    const stored = await chrome.storage.local.get([STORAGE_KEYS.deviceCredential]);
    const value = stored?.[STORAGE_KEYS.deviceCredential] as Partial<StoredDeviceCredential> | undefined;
    if (!value || typeof value !== "object") return null;
    const token = String(value.token || "");
    if (!token.startsWith("hkd_")) return null;
    return {
      token,
      deviceId: String(value.deviceId || ""),
      tenantId: String(value.tenantId || ""),
      backendUrl: String(value.backendUrl || "").replace(/\/+$/, ""),
      expiresAt: value.expiresAt ? String(value.expiresAt) : undefined,
      refreshAfter: value.refreshAfter ? String(value.refreshAfter) : undefined,
    };
  } catch {
    return null;
  }
}

let deviceCredentialRecovery: (() => Promise<string | null>) | null = null;

/** device-enrollment.ts: how to get a new device credential when the server refuses the saved one (enrol again). */
export function setDeviceCredentialRecovery(recover: (() => Promise<string | null>) | null): void {
  deviceCredentialRecovery = recover;
}

function normalizedApiPath(path: string): string {
  const trimmed = String(path || "").trim();
  if (!trimmed) return "/";
  if (trimmed.startsWith("/")) return trimmed;
  return `/${trimmed}`;
}

async function saveTokens(accessToken: string, refreshToken: string): Promise<void> {
  await writeSessionTokens({ accessToken, refreshToken });
  await removeLegacyLocalTokens();
}

function resolveTenantId(payload: AuthTokensResponse, fallbackTenantId?: string): string {
  const selected = String(payload.selected_tenant_id || "").trim();
  if (selected) return selected;
  const firstTenant = Array.isArray(payload.tenants) ? String(payload.tenants[0]?.id || "").trim() : "";
  if (firstTenant) return firstTenant;
  return String(fallbackTenantId || "").trim();
}

function looksLikeJwt(token: string): boolean {
  const parts = String(token || "").trim().split(".");
  return parts.length === 3 && parts.every((part) => part.length > 0);
}

function refreshTokenRequestKey(settings: ExtensionSettings): string {
  return [settings.backendUrl, settings.tenantId, settings.refreshToken].join("|");
}

async function performRefreshAccessToken(settings: ExtensionSettings): Promise<ExtensionSettings | null> {
  const response = await fetch(`${settings.backendUrl}/auth/refresh`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ refresh_token: settings.refreshToken }),
  });
  if (!response.ok) return null;

  const payload = await response.json() as AuthTokensResponse;
  const accessToken = String(payload.access_token || "").trim();
  const refreshToken = String(payload.refresh_token || settings.refreshToken).trim();
  if (!accessToken || !refreshToken) return null;

  await saveTokens(accessToken, refreshToken);
  return {
    ...settings,
    accessToken,
    refreshToken,
  };
}

export async function refreshAccessToken(settingsOverride?: ExtensionSettings): Promise<ExtensionSettings | null> {
  const settings = settingsOverride || await getSettings();
  if (!settings.backendUrl || !settings.refreshToken || !looksLikeJwt(settings.refreshToken)) return null;

  const key = refreshTokenRequestKey(settings);
  if (refreshAccessTokenInFlight?.key === key) {
    return refreshAccessTokenInFlight.promise;
  }

  const promise = performRefreshAccessToken(settings).finally(() => {
    if (refreshAccessTokenInFlight?.promise === promise) {
      refreshAccessTokenInFlight = null;
    }
  });
  refreshAccessTokenInFlight = { key, promise };
  return promise;
}

export async function fetchWithTenantAuth(
  path: string,
  init?: RequestInit,
  options?: {
    settings?: ExtensionSettings;
    extraHeaders?: Record<string, string>;
  }
): Promise<Response> {
  let settings = options?.settings || await getSettings();
  if (!settings.backendUrl || !settings.tenantId) {
    throw new Error("Extension settings incomplete: backend URL and tenant ID are required.");
  }

  const extraHeaders = options?.extraHeaders || {};
  const method = String(init?.method || "GET").toUpperCase();
  const endpoint = `${settings.backendUrl}${normalizedApiPath(path)}`;

  const doRequest = async (accessToken: string): Promise<Response> => {
    const headers = new Headers(init?.headers || {});
    for (const [name, value] of Object.entries(extraHeaders)) {
      if (String(value || "").trim()) headers.set(name, value);
    }
    headers.set("Authorization", `Bearer ${accessToken}`);
    headers.set("X-Tenant-ID", settings.tenantId);
    if (!headers.has("Content-Type") && method !== "GET" && method !== "HEAD") {
      headers.set("Content-Type", "application/json");
    }
    return await fetch(endpoint, {
      ...init,
      method,
      headers,
    });
  };

  if (!settings.accessToken && settings.refreshToken) {
    const refreshed = await refreshAccessToken(settings);
    if (refreshed) settings = refreshed;
  }

  if (!settings.accessToken && !settings.refreshToken && settings.deviceToken) {
    // Silent rollout: no one signed in; the device credential from the managed enrolment token.
    let response = await doRequest(settings.deviceToken);
    if (response.status === 401 && deviceCredentialRecovery) {
      const recovered = await deviceCredentialRecovery().catch(() => null);
      if (recovered) response = await doRequest(recovered);
    }
    return response;
  }

  if (!settings.accessToken) {
    throw new Error("Extension auth session missing. Sign in once in extension options.");
  }

  let response = await doRequest(settings.accessToken);
  if (response.status === 401 && settings.refreshToken) {
    const refreshed = await refreshAccessToken(settings);
    if (refreshed?.accessToken) {
      settings = refreshed;
      response = await doRequest(settings.accessToken);
    }
  }
  return response;
}

export async function signInWithCredentials(input: {
  backendUrl: string;
  email: string;
  password: string;
  tenantId?: string;
}): Promise<SignInResult> {
  const backendUrl = String(input.backendUrl || "").trim().replace(/\/+$/, "");
  const email = String(input.email || "").trim();
  const password = String(input.password || "");
  const requestedTenant = String(input.tenantId || "").trim();
  if (!backendUrl) throw new Error("Backend URL is required");
  if (!email || !password) throw new Error("Email and password are required");

  // The address as typed, then with /api added (the console and the API share one address; /api is the API), then the
  // plain-http address a downloaded package names for a server whose HTTPS certificate the browser does not trust.
  const candidates = [backendUrl];
  if (!/\/api$/i.test(backendUrl)) candidates.push(`${backendUrl}/api`);
  const bundled = await readBundledServerConfig();
  if (bundled && (bundled.backendUrl === backendUrl || candidates.includes(bundled.backendUrl))) {
    for (const url of bundled.fallbackBackendUrls) if (!candidates.includes(url)) candidates.push(url);
  }
  let response: Response | null = null;
  let workingUrl = backendUrl;
  let networkError: unknown = null;
  for (const candidate of candidates) {
    let attempt: Response;
    try {
      attempt = await fetch(`${candidate}/auth/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email, password }),
      });
    } catch (error) {
      networkError = error;
      continue;
    }
    const isHtml = String(attempt.headers.get("content-type") || "").toLowerCase().includes("text/html");
    if (!attempt.ok && isHtml && candidate !== candidates[candidates.length - 1]) {
      // The console's own page, not the API: try the next address.
      continue;
    }
    response = attempt;
    workingUrl = candidate;
    break;
  }
  if (!response) {
    throw new Error(
      `Could not reach Hawk AI at ${backendUrl}${networkError ? ` (${String(networkError)})` : ""}. Check the address; a server with its own (self-signed) certificate needs its plain-http address, for example http://localhost:3080/api.`,
    );
  }
  if (!response.ok) {
    let detail = "";
    try {
      detail = (await response.text() || "").trim();
    } catch {
      detail = "";
    }
    if (/^\s*</.test(detail)) {
      detail = "the address answered with a web page, not the Hawk AI API: check that the Backend URL ends with /api";
    }
    const suffix = detail ? ` - ${detail.slice(0, 300)}` : "";
    throw new Error(`Sign in failed: ${response.status}${suffix}`);
  }

  const payload = await response.json() as AuthTokensResponse;
  const accessToken = String(payload.access_token || "").trim();
  const refreshToken = String(payload.refresh_token || "").trim();
  const tokenType = String(payload.token_type || "bearer").trim() || "bearer";
  const expiresIn = Number(payload.expires_in || 0) || 0;
  const tenantId = requestedTenant || resolveTenantId(payload, requestedTenant);
  const actorRole = Array.isArray(payload.tenants)
    ? String(payload.tenants.find((tenant) => String(tenant?.id || "").trim() === tenantId)?.role || payload.tenants[0]?.role || "").trim()
    : "";

  if (!accessToken || !refreshToken || !tenantId) {
    throw new Error("Sign in response missing required session fields.");
  }

  await chrome.storage.local.set({
    [STORAGE_KEYS.backendUrl]: workingUrl,
    [STORAGE_KEYS.tenantId]: tenantId,
    [STORAGE_KEYS.authEmail]: email,
    [STORAGE_KEYS.actorRole]: actorRole,
  });
  await saveTokens(accessToken, refreshToken);

  return {
    backendUrl: workingUrl,
    tenantId,
    accessToken,
    refreshToken,
    tokenType,
    expiresIn,
    actorRole,
  };
}

export async function getCachedPolicy(): Promise<ExtensionPolicy | null> {
  const stored = await chrome.storage.local.get([STORAGE_KEYS.cachedPolicy]);
  const payload = stored[STORAGE_KEYS.cachedPolicy];
  if (!payload || typeof payload !== "object") return null;
  return normalizePolicyPayload(payload as ExtensionPolicy);
}

async function updateDynamicBlockRules(policy: ExtensionPolicy): Promise<void> {
  const normalizedBlocked = sanitizeBlockedDomains(policy.blocked_domains);
  const previous = await chrome.storage.local.get([STORAGE_KEYS.dynamicRuleIds]);
  const previousIds = Array.isArray(previous[STORAGE_KEYS.dynamicRuleIds]) ? previous[STORAGE_KEYS.dynamicRuleIds] as number[] : [];
  // Always clear our managed DNR id range to prevent stale domain blocks from older/corrupted local state.
  const removeRuleIds = Array.from(new Set([...previousIds, ...managedRuleIds()]));
  // Main frame and embedded frames are blocked; the service worker then shows the Hawk AI blocked page in the tab.
  const addRules = buildBlockedSiteRules(normalizedBlocked);

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds,
    addRules,
  });
  await chrome.storage.local.set({ [STORAGE_KEYS.dynamicRuleIds]: addRules.map((rule) => rule.id) });
}

export async function syncPolicyNow(): Promise<ExtensionPolicy | null> {
  const settings = await getSettings();
  if (!settings.backendUrl || !settings.tenantId) return null;

  const response = await fetchWithTenantAuth("/extension/policy-sync", {
    method: "GET",
  }, {
    settings,
    extraHeaders: {
      "X-Browser-Profile": settings.browserProfile,
      "Content-Type": "application/json",
    },
  });

  if (!response.ok) {
    let detail = "";
    try {
      detail = (await response.text() || "").trim();
    } catch {
      detail = "";
    }
    const suffix = detail ? ` - ${detail.slice(0, 300)}` : "";
    throw new Error(`Policy sync failed: ${response.status}${suffix}`);
  }

  const raw = await response.json() as ExtensionPolicy & { extension_version?: string | null };
  const payload = normalizePolicyPayload(raw);
  // A newer extension on this server: ask Chrome to fetch it now, not at its own check hours later.
  void maybeRequestExtensionUpdate(raw?.extension_version).catch(() => undefined);
  const catalogue = catalogueFromPayload(payload, "policy");
  await chrome.storage.local.set({
    [STORAGE_KEYS.cachedPolicy]: payload,
    [STORAGE_KEYS.lastSyncAt]: new Date().toISOString(),
    ...(catalogue ? { [STORAGE_KEYS.catalogueCache]: catalogue } : {}),
  });
  await updateDynamicBlockRules(payload);
  await updateConnectorRules(payload, catalogue).catch(() => undefined);
  return payload;
}

/** The AI connector rules (a separate update: a rule Chrome refuses never takes the blocked-site rules with it). */
async function updateConnectorRules(policy: ExtensionPolicy, catalogue: CatalogueData | null): Promise<void> {
  await installConnectorRules(policy.ai_connector_policy, resolveConnectorCatalogue(catalogue || await getCachedCatalogue()));
}

const MAX_CATALOGUE_BYTES = 512 * 1024;

/** The catalogue fields of a policy sync or public catalogue answer (kept as data; validated where they are used). */
export function catalogueFromPayload(payload: unknown, source: "policy" | "public"): CatalogueData | null {
  if (!payload || typeof payload !== "object") return null;
  const raw = payload as Record<string, unknown>;
  const hasSites = typeof raw.site_profiles_version === "string" && Array.isArray(raw.site_profiles);
  const hasDetection = typeof raw.detection_patterns_version === "string"
    && !!raw.detection_patterns && typeof raw.detection_patterns === "object" && !Array.isArray(raw.detection_patterns);
  const hasConnectors = typeof raw.connector_catalogue_version === "string"
    && !!raw.connector_catalogue && typeof raw.connector_catalogue === "object" && !Array.isArray(raw.connector_catalogue);
  if (!hasSites && !hasDetection && !hasConnectors) return null;
  const out: CatalogueData = { source, fetched_at: new Date().toISOString() };
  if (hasSites) {
    out.site_profiles_version = raw.site_profiles_version as string;
    out.site_profiles = raw.site_profiles as unknown[];
    if (Array.isArray(raw.site_profiles_disabled)) out.site_profiles_disabled = raw.site_profiles_disabled.slice(0, 50);
  }
  if (hasDetection) {
    out.detection_patterns_version = raw.detection_patterns_version as string;
    out.detection_patterns = raw.detection_patterns as Record<string, unknown>;
  }
  if (hasConnectors) {
    out.connector_catalogue_version = raw.connector_catalogue_version as string;
    out.connector_catalogue = raw.connector_catalogue as Record<string, unknown>;
  }
  try {
    if (JSON.stringify(out).length > MAX_CATALOGUE_BYTES) return null;
  } catch {
    return null;
  }
  return out;
}

export async function getCachedCatalogue(): Promise<CatalogueData | null> {
  try {
    const stored = await chrome.storage.local.get([STORAGE_KEYS.catalogueCache]);
    const value = stored[STORAGE_KEYS.catalogueCache];
    return value && typeof value === "object" ? value as CatalogueData : null;
  } catch {
    return null;
  }
}

export const PUBLIC_CATALOGUE_PATH = "/downloads/extension-catalogue";

/**
 * The server's public catalogue (no sign-in): the site catalogue and detection data only, nothing tenant-specific.
 * Fetched from the address the extension knows without anyone signing in (managed policy, saved, or the downloaded
 * package's hawk-server.json); never from the built-in localhost default. A catalogue from a signed-in policy sync is
 * not replaced by the public one of the same server.
 */
export async function refreshPublicCatalogue(): Promise<CatalogueData | null> {
  const settings = await getSettings();
  if (settings.backendUrlSource === "default" || !settings.backendUrl) return null;
  const response = await fetch(`${settings.backendUrl}${PUBLIC_CATALOGUE_PATH}`, {
    method: "GET",
    headers: { Accept: "application/json" },
    credentials: "omit",
    cache: "no-store",
  });
  if (!response.ok) throw new Error(`Catalogue fetch failed: ${response.status}`);
  const text = await response.text();
  if (text.length > MAX_CATALOGUE_BYTES) throw new Error("Catalogue too large");
  const catalogue = catalogueFromPayload(JSON.parse(text), "public");
  if (!catalogue) return null;
  const existing = await getCachedCatalogue();
  if (existing?.source === "policy" && settings.tenantId && (settings.accessToken || settings.refreshToken)) {
    // Signed in: the policy sync's catalogue (which may carry the tenant's own changes later) stays in use.
    return existing;
  }
  await chrome.storage.local.set({ [STORAGE_KEYS.catalogueCache]: catalogue });
  return catalogue;
}
