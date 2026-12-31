const KNOWN_REASONS = new Set([
  'agent_session_revoked', 'agent_session_expired', 'agent_session_inactive',
  'agent_session_required', 'mcp_session_authority_denied',
  'governance_context_blocked', 'governance_fail_secure',
  'tool_fingerprint_unapproved', 'tool_metadata_drift',
  // Opening an MCP session (POST /gateway/mcp/sessions/open, detail.reason_code).
  'mcp_session_owner_attestation_required', 'mcp_session_owner_attestation_expired',
  'mcp_session_owner_attestation_invalid', 'mcp_session_token_not_found', 'mcp_session_token_expired',
  'mcp_session_token_revoked', 'mcp_session_agent_mismatch', 'mcp_session_agent_inactive',
  'mcp_session_persisted_purpose_required', 'mcp_session_expired', 'mcp_session_ai_system_not_found',
  'mcp_session_context_outside_authority',
  // Application keys (detail.code).
  'invalid_app_key', 'app_key_revoked', 'app_key_expired', 'app_key_scope', 'app_key_route_not_allowed',
  'app_key_binding_mismatch', 'app_key_rate_limited', 'app_key_owner_without_access', 'tenant_mismatch',
]);
export const APP_KEY_PREFIX = 'hk_app_';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export class HawkGatewayError extends Error {
  constructor({ httpStatus = null, reasonCode = 'http_error', correlationId = null } = {}) {
    super('Hawk gateway request failed');
    this.name = 'HawkGatewayError';
    this.httpStatus = Number.isInteger(httpStatus) && httpStatus >= 100 && httpStatus <= 599 ? httpStatus : null;
    this.reasonCode = KNOWN_REASONS.has(reasonCode) || ['request_schema_invalid', 'unauthenticated', 'forbidden', 'not_found', 'conflict', 'rate_limited', 'service_unavailable', 'internal_error', 'http_error', 'transport_error', 'timeout', 'response_invalid'].includes(reasonCode) ? reasonCode : 'http_error';
    this.correlationId = typeof correlationId === 'string' && UUID.test(correlationId) ? correlationId : null;
  }
}

export function safeHawkReason(status, parsed) {
  for (const raw of [parsed?.detail?.reason_code, parsed?.detail?.code]) {
    if (typeof raw === 'string' && KNOWN_REASONS.has(raw)) return raw;
  }
  return ({ 401: 'unauthenticated', 403: 'forbidden', 404: 'not_found', 409: 'conflict', 422: 'request_schema_invalid', 429: 'rate_limited' })[status]
    || (status >= 500 ? status === 503 ? 'service_unavailable' : 'internal_error' : 'http_error');
}

export class HawkGatewayClient {
  /**
   * Calls Hawk's API as a person (accessToken + tenantId) or with an application key (appKey, hk_app_...: the tenant
   * and the AI system are the key's; the key needs the "mcp" scope and reaches only the MCP proxy's routes).
   */
  constructor({ apiUrl, tenantId, accessToken, appKey, timeoutMs = 8000 }) {
    if (!apiUrl || !apiUrl.trim()) {
      throw new Error("HAWK_API_URL is required");
    }
    const key = typeof appKey === "string" ? appKey.trim() : "";
    if (key) {
      if (!key.startsWith(APP_KEY_PREFIX) || key.length > 256 || /\s/.test(key)) {
        throw new Error("HAWK_APP_KEY must be an application key (hk_app_...)");
      }
    } else {
      if (!tenantId || !tenantId.trim()) {
        throw new Error("HAWK_TENANT_ID is required");
      }
      if (!accessToken || !accessToken.trim()) {
        throw new Error("HAWK_ACCESS_TOKEN is required");
      }
    }
    this.apiUrl = apiUrl.replace(/\/+$/, "");
    this.tenantId = tenantId && tenantId.trim() ? tenantId : null;
    this.accessToken = key || accessToken;
    this.usesAppKey = Boolean(key);
    this.timeoutMs = timeoutMs;
  }

  authorize(payload) {
    const { client_app: _clientApp, ...gatewayPayload } = payload;
    return this.#post("/gateway/mcp/authorize", gatewayPayload);
  }

  scanTool(payload, options = {}) {
    return this.#post("/gateway/mcp/tools/scan", payload, options);
  }

  /**
   * Hawk AI Deceive: POST /deception/mcp/decoys, the decoy tools to add for this MCP server ({decoys: [...]}).
   * Empty without the Deceive licence (403 module_not_licensed): the proxy then adds none.
   */
  decoyTools({ mcpServerId } = {}, options = {}) {
    return this.#post("/deception/mcp/decoys", { mcp_server_id: String(mcpServerId || "").slice(0, 256) }, options);
  }

  /** Hawk AI Deceive: POST /deception/mcp/hits, an agent called a decoy tool (its arguments only as a digest). */
  reportDecoyHit(payload, options = {}) {
    return this.#post("/deception/mcp/hits", payload, options);
  }

  /**
   * Hawk AI Deceive (HK-00.03.85): POST /deception/mcp/canaries, the SHA-256 of each canary-shaped value seen in a
   * tool call's arguments or result. Never the values, the arguments or the result.
   */
  reportCanaries(payload, options = {}) {
    return this.#post("/deception/mcp/canaries", payload, options);
  }

  /** POST /gateway/mcp/sessions/open: a persisted MCP session bound to the agent and its capability token. */
  openSession(payload) {
    return this.#post("/gateway/mcp/sessions/open", payload);
  }

  async #post(path, payload, { signal } = {}) {
    const controller = new AbortController();
    const abort = () => controller.abort();
    if (signal?.aborted) {
      controller.abort();
    } else {
      signal?.addEventListener("abort", abort, { once: true });
    }
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      let response;
      try {
        response = await fetch(`${this.apiUrl}${path}`, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${this.accessToken}`,
          "Content-Type": "application/json",
          ...(this.tenantId ? { "X-Tenant-ID": this.tenantId } : {}),
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      } catch {
        throw new HawkGatewayError({ reasonCode: controller.signal.aborted ? 'timeout' : 'transport_error' });
      }
      let parsed;
      try {
        const text = await response.text();
        parsed = text ? JSON.parse(text) : {};
      } catch {
        parsed = {};
        if (response.ok) throw new HawkGatewayError({ httpStatus: response.status, reasonCode: 'response_invalid' });
      }
      if (!response.ok) {
        throw new HawkGatewayError({ httpStatus: response.status, reasonCode: safeHawkReason(response.status, parsed), correlationId: response.headers?.get?.('x-request-id') });
      }
      return parsed;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    }
  }
}
