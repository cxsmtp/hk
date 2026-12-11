// Imported first by the content script, so every listener it adds goes through the instance guard (instance-guard.ts).
// Only in a real extension page context: unit tests that import the content script without one keep the browser's own
// addEventListener.
import { installInstanceGuard, type InstanceGuard } from "./instance-guard";

function inExtensionContentScript(): boolean {
  try {
    return typeof document !== "undefined" && Boolean(globalThis.chrome?.runtime?.id);
  } catch {
    return false;
  }
}

export const contentScriptInstance: InstanceGuard | null = inExtensionContentScript() ? installInstanceGuard() : null;
