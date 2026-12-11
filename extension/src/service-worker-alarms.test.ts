import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const source = readFileSync(fileURLToPath(new URL("./service-worker.ts", import.meta.url)), "utf8");

describe("policy-sync alarm", () => {
  it("retries a failed device enrolment before it syncs policy", () => {
    // Enrolment that failed at startup must not wait for the 15-minute heartbeat: the organisation's policy
    // (Block mode, page rules) applies only to an enrolled device.
    const handler = source.slice(source.indexOf("if (alarm.name === POLICY_ALARM)"), source.indexOf("if (alarm.name === TELEMETRY_ALARM)"));
    const enrol = handler.indexOf("ensureDeviceEnrollment()");
    expect(enrol).toBeGreaterThan(0);
    expect(enrol).toBeLessThan(handler.indexOf("safeSyncPolicyNow()"));
  });
});
