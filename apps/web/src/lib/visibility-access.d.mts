export const VISIBILITY_ACCESS_TTL_MS: number;
export const VISIBILITY_REFUSAL: string;
export function createVisibilityGate(input: {
  loadAccess: () => Promise<{ capabilities?: string[] } | null | undefined>;
  refuse: () => Error;
  now?: () => number;
  ttlMs?: number;
}): {
  guard<T>(key: string, capability: string, call: () => Promise<T>): Promise<T>;
  clear(): void;
};
