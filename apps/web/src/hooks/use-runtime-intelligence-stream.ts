"use client";

import { useEffect, useRef } from "react";

import { getSession } from "@/lib/auth";
import { API_BASE_URL } from "@/lib/api-url";
import type { RuntimeStreamEvent } from "@/lib/types";

type RuntimeStreamChannel = "overview" | "activity" | "chains" | "patterns" | "recommendations";

type UseRuntimeIntelligenceStreamOptions = {
  channel: RuntimeStreamChannel;
  enabled?: boolean;
  onEvent: (event: RuntimeStreamEvent) => void;
  onReconnect?: () => void;
  onConnectionStateChange?: (connected: boolean) => void;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
};

const API_URL = API_BASE_URL;
/** Sent by the server first on each connection (apps/api/app/services/runtime_intelligence/streaming.py). */
export const STREAM_CONNECTED_EVENT = "runtime.stream.connected";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function parseSseBuffer(
  input: string,
  onEvent: (event: RuntimeStreamEvent) => void,
): string {
  const chunks = input.split("\n\n");
  const complete = chunks.slice(0, -1);
  const remainder = chunks[chunks.length - 1] || "";

  for (const chunk of complete) {
    const block = chunk.trim();
    if (!block || block.startsWith(":")) continue;
    const lines = block.split("\n");
    let eventType = "";
    const dataLines: string[] = [];

    for (const line of lines) {
      if (line.startsWith("event:")) {
        eventType = line.slice("event:".length).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice("data:".length).trim());
      }
    }

    if (!dataLines.length) continue;

    try {
      const payload = JSON.parse(dataLines.join("\n")) as RuntimeStreamEvent;
      const normalized = {
        ...payload,
        event_type: String(payload.event_type || eventType || "").trim() || eventType,
      } as RuntimeStreamEvent;
      onEvent(normalized);
    } catch {
      continue;
    }
  }

  return remainder;
}

export function useRuntimeIntelligenceStream(options: UseRuntimeIntelligenceStreamOptions): void {
  const abortRef = useRef<AbortController | null>(null);
  const onEventRef = useRef(options.onEvent);
  const onReconnectRef = useRef(options.onReconnect);
  const onConnectionStateChangeRef = useRef(options.onConnectionStateChange);

  useEffect(() => {
    onEventRef.current = options.onEvent;
    onReconnectRef.current = options.onReconnect;
    onConnectionStateChangeRef.current = options.onConnectionStateChange;
  }, [options.onEvent, options.onReconnect, options.onConnectionStateChange]);

  useEffect(() => {
    const enabled = options.enabled !== false;
    if (!enabled) return;

    let stopped = false;
    let hasConnectedOnce = false;

    const start = async () => {
      let attempt = 0;
      while (!stopped) {
        const session = getSession();
        if (!session?.tenantId) {
          onConnectionStateChangeRef.current?.(false);
          await sleep(1000);
          continue;
        }

        const controller = new AbortController();
        abortRef.current = controller;

        try {
          const response = await fetch(`${API_URL}/runtime-intelligence/stream/${options.channel}`, {
            method: "GET",
            headers: {
              Accept: "text/event-stream",
              "X-Tenant-ID": session.tenantId,
            },
            // The session cookie (apps/api/app/core/session_cookies.py): a GET, so no CSRF token.
            credentials: "include",
            cache: "no-store",
            signal: controller.signal,
          });

          if (!response.ok || !response.body) {
            throw new Error(`SSE connection failed: ${response.status}`);
          }

          attempt = 0;
          onConnectionStateChangeRef.current?.(true);
          if (hasConnectedOnce) {
            onReconnectRef.current?.();
          }
          hasConnectedOnce = true;

          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";

          while (!stopped) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            buffer = parseSseBuffer(buffer, (event) => {
              // The server's hello on every connection is not an update: onConnectionStateChange already says the
              // stream is up, and passed on it made each page load its data a second time right after the first.
              if (event.event_type === STREAM_CONNECTED_EVENT) return;
              onEventRef.current(event);
            });
          }
        } catch {
          onConnectionStateChangeRef.current?.(false);
        } finally {
          abortRef.current = null;
        }

        if (stopped) break;
        attempt += 1;
        const base = Math.max(250, options.reconnectBaseMs ?? 1000);
        const max = Math.max(base, options.reconnectMaxMs ?? 15000);
        const delay = Math.min(max, base * (2 ** Math.min(attempt, 6)));
        await sleep(delay);
      }
    };

    start().catch(() => undefined);

    return () => {
      stopped = true;
      abortRef.current?.abort();
      onConnectionStateChangeRef.current?.(false);
    };
  }, [
    options.channel,
    options.enabled,
    options.reconnectBaseMs,
    options.reconnectMaxMs,
  ]);
}
