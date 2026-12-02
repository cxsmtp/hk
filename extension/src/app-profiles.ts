// The AI site profiles come from the site catalogue (catalogue/site-catalogue.ts): built into the extension, replaced by
// the Hawk AI server's synced catalogue once one has arrived (data only). Only the scoring below is code.
import {
  activeSiteCatalogue,
  GENERIC_APP_ID,
  genericSiteProfile,
  type AppRiskLevel,
  type FallbackStrategy,
  type SiteProfile,
} from "./catalogue/site-catalogue";

export type { AppRiskLevel, FallbackStrategy };

/** A site profile: the built-in ids are chatgpt, claude, gemini, perplexity and generic_ai_app; a synced catalogue adds more. */
export type AppProfile = SiteProfile;

export type AppDetectionConfidence = {
  app_detected: boolean;
  confidence: number;
  signals: string[];
  profile: AppProfile;
};

/** The built-in generic profile (the one in use is genericSiteProfile(), from the active catalogue). */
export const GENERIC_AI_APP_PROFILE: AppProfile = genericSiteProfile();

function knownProfiles(): AppProfile[] {
  return activeSiteCatalogue().profiles.filter((profile) => profile.app_id !== GENERIC_APP_ID);
}

function normalizeDomain(raw: string): string {
  return String(raw || "").trim().toLowerCase().replace(/^www\./, "");
}

function domainMatches(candidate: string, expected: string): boolean {
  const c = normalizeDomain(candidate);
  const e = normalizeDomain(expected);
  if (!c || !e) return false;
  return c === e || c.endsWith(`.${e}`);
}

function hasAnySelectorMatch(root: ParentNode | null | undefined, selectors: string[]): boolean {
  if (!root || !selectors.length || typeof (root as ParentNode).querySelector !== "function") return false;
  return selectors.some((selector) => {
    try {
      return Boolean((root as ParentNode).querySelector(selector));
    } catch {
      return false;
    }
  });
}

function computeKnownProfileConfidence(
  profile: AppProfile,
  input: { domain: string; title?: string | null; root?: ParentNode | null },
): AppDetectionConfidence {
  const signals: string[] = [];
  let score = 0;
  const domain = normalizeDomain(input.domain);
  const title = String(input.title || "").toLowerCase();

  if (profile.domains.some((item) => domainMatches(domain, item))) {
    score += 0.52;
    signals.push("domain_match");
  }
  if (title.includes(profile.name.toLowerCase())) {
    score += 0.2;
    signals.push("title_match");
  }
  if (hasAnySelectorMatch(input.root, profile.known_input_selectors)) {
    score += 0.18;
    signals.push("input_selector_match");
  }
  if (hasAnySelectorMatch(input.root, profile.submit_selectors)) {
    score += 0.1;
    signals.push("submit_selector_match");
  }

  const confidence = Math.max(0, Math.min(1, score));
  return {
    app_detected: confidence >= 0.45,
    confidence,
    signals,
    profile,
  };
}

function computeGenericConfidence(input: {
  domain: string;
  url?: string | null;
  title?: string | null;
  root?: ParentNode | null;
}): AppDetectionConfidence {
  const generic = genericSiteProfile();
  const signals: string[] = [];
  let score = 0;
  const title = String(input.title || "").toLowerCase();
  const url = String(input.url || "").toLowerCase();
  const domain = normalizeDomain(input.domain);

  const keywords = [
    "ai",
    "assistant",
    "chat",
    "prompt",
    "model",
    "copilot",
    "llm",
    "agent",
  ];
  if (keywords.some((item) => title.includes(item) || url.includes(item) || domain.includes(item))) {
    score += 0.3;
    signals.push("keyword_match");
  }

  if (hasAnySelectorMatch(input.root, generic.page_hint_selectors)) {
    score += 0.4;
    signals.push("chat_ui_structure");
  }

  if (hasAnySelectorMatch(input.root, generic.upload_selectors)) {
    score += 0.15;
    signals.push("upload_capability");
  }

  if (hasAnySelectorMatch(input.root, generic.submit_selectors)) {
    score += 0.15;
    signals.push("submit_capability");
  }

  const confidence = Math.max(0, Math.min(1, score));
  return {
    app_detected: confidence >= 0.5,
    confidence,
    signals,
    profile: generic,
  };
}

export function getAllAppProfiles(): AppProfile[] {
  return [...knownProfiles(), genericSiteProfile()];
}

export function detectAppProfile(input: {
  domain: string;
  url?: string | null;
  title?: string | null;
  root?: ParentNode | null;
}): AppDetectionConfidence {
  const knownMatches = knownProfiles()
    .map((profile) => computeKnownProfileConfidence(profile, input))
    .filter((result) => result.app_detected)
    .sort((left, right) => right.confidence - left.confidence);
  if (knownMatches.length > 0) {
    return knownMatches[0];
  }
  return computeGenericConfidence(input);
}
