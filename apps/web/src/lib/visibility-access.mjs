/**
 * People visibility (app/services/user_visibility_service.py): named people, their actions and groups need an audited
 * grant, even for the Owner. The console asks GET /user-visibility/my-access what the signed-in person holds and
 * answers a call they are not granted itself, with the same refusal the API would give, so the browser does not log a
 * refused request on every visit. The pages already turn that refusal into "turn on people visibility".
 *
 * The answer is kept for a short time and per tenant; a new grant clears it. If my-access itself fails (an older
 * server, a network blip) the call goes to the API as before.
 */

export const VISIBILITY_ACCESS_TTL_MS = 30_000;
export const VISIBILITY_REFUSAL = "visibility_capability_required";

export function createVisibilityGate({ loadAccess, refuse, now = () => Date.now(), ttlMs = VISIBILITY_ACCESS_TTL_MS }) {
  let cached = null; // { key, at, promise }

  function access(key) {
    if (cached && cached.key === key && now() - cached.at < ttlMs) return cached.promise;
    const promise = Promise.resolve()
      .then(loadAccess)
      .then((value) => new Set(Array.isArray(value?.capabilities) ? value.capabilities.map(String) : []))
      .catch(() => null);
    cached = { key, at: now(), promise };
    return promise;
  }

  return {
    async guard(key, capability, call) {
      const held = await access(key);
      if (held && !held.has(capability)) throw refuse();
      return call();
    },
    clear() {
      cached = null;
    },
  };
}
