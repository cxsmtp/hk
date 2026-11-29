import { request } from "@/lib/api";
import type {
  BlockSteps,
  ConnectionTestResult,
  DriveConnectionView,
  DriveProviderSlug,
  GrantList,
  RevokeResult,
  SetupGuide,
} from "@/lib/drive-agent-access";

const base = (slug: DriveProviderSlug) => `/integrations/${slug}/agent-access`;

export const driveAgentAccessApi = {
  setup: (slug: DriveProviderSlug) => request<SetupGuide>(`${base(slug)}/setup`),
  connection: (slug: DriveProviderSlug) => request<DriveConnectionView>(`${base(slug)}/connection`),
  saveGoogle: (payload: { admin_email: string; customer_id?: string; service_account_json?: string }) =>
    request<DriveConnectionView>(`${base("google-drive")}/connection`, { method: "PUT", body: JSON.stringify(payload) }),
  saveZoho: (payload: { data_centre: string; client_id?: string; client_secret?: string; grant_code?: string; team_id?: string }) =>
    request<DriveConnectionView>(`${base("zoho-workdrive")}/connection`, { method: "PUT", body: JSON.stringify(payload) }),
  disconnect: (slug: DriveProviderSlug) => request<{ deleted: boolean }>(`${base(slug)}/connection`, { method: "DELETE" }),
  test: (slug: DriveProviderSlug) => request<ConnectionTestResult>(`${base(slug)}/connection/test`, { method: "POST" }),
  sync: (slug: DriveProviderSlug) => request<Record<string, unknown>>(`${base(slug)}/sync`, { method: "POST" }),
  grants: (slug: DriveProviderSlug) => request<GrantList>(`${base(slug)}/grants`),
  previewRevoke: (grantId: string, payload: { user_ids?: string[] }) =>
    request<RevokeResult>(`${base("google-drive")}/grants/${encodeURIComponent(grantId)}/revoke/preview`, { method: "POST", body: JSON.stringify(payload) }),
  executeRevoke: (grantId: string, payload: { preview_id: string; confirm: boolean }) =>
    request<RevokeResult>(`${base("google-drive")}/grants/${encodeURIComponent(grantId)}/revoke/execute`, { method: "POST", body: JSON.stringify(payload) }),
  actions: (slug: DriveProviderSlug) => request<{ items: Array<Record<string, unknown>> }>(`${base(slug)}/actions`),
  blockSteps: (grantId: string) => request<BlockSteps>(`${base("google-drive")}/grants/${encodeURIComponent(grantId)}/block-steps`),
};
