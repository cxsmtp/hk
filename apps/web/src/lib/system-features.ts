/**
 * The API modules that are off unless the server turns them on (GET /system/features, app/api/routers/system.py).
 * Their routes answer 404 while off, so a page asks here first, leaves the module's calls out, and says plainly that
 * it is not turned on, instead of calling them and losing a section without a word.
 */
export type SystemFeatures = {
  control_coverage: boolean;
  discovery_scans: boolean;
  endpoint_metadata_inventory: boolean;
  evidence_resolution: boolean;
  maturity_curve: boolean;
  policy_pack_platform: boolean;
  native_controls: boolean;
};

export type SystemFeature = keyof SystemFeatures;

/** When the server cannot say (an older API, or the call failed), each module is asked for and speaks for itself. */
export const ALL_FEATURES_ON: SystemFeatures = {
  control_coverage: true,
  discovery_scans: true,
  endpoint_metadata_inventory: true,
  evidence_resolution: true,
  maturity_curve: true,
  policy_pack_platform: true,
  native_controls: true,
};

/** The answer, with any module an older server does not name treated as on (it is then asked for as before). */
export function readSystemFeatures(body: Partial<Record<SystemFeature, unknown>> | null | undefined): SystemFeatures {
  const features = { ...ALL_FEATURES_ON };
  for (const key of Object.keys(features) as SystemFeature[]) {
    if (body && body[key] === false) features[key] = false;
  }
  return features;
}

const FEATURE_NAMES: Record<SystemFeature, string> = {
  control_coverage: "Control Coverage",
  discovery_scans: "Discovery scans",
  endpoint_metadata_inventory: "Endpoint metadata inventory",
  evidence_resolution: "Ecosystem resolution",
  maturity_curve: "Maturity Curve",
  policy_pack_platform: "Policy packs",
  native_controls: "Native control points",
};

/** "Discovery scans are not turned on on this server." — the one sentence every page uses for a module that is off. */
export function featureOffMessage(feature: SystemFeature): string {
  return `${FEATURE_NAMES[feature]} is not turned on on this server, so there is nothing to show here. An administrator can turn it on in the server's settings.`;
}
