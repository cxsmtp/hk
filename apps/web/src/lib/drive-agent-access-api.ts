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
  revoke: (grantId: string, payload: { dry_run: boolean; user_ids?: string[]; confirm_text?: string }) =>
    request<RevokeResult>(`${base("google-drive")}/grants/${encodeURIComponent(grantId)}/revoke`, { method: "POST", body: JSON.stringify(payload) }),
  blockSteps: (grantId: string) => request<BlockSteps>(`${base("google-drive")}/grants/${encodeURIComponent(grantId)}/block-steps`),
};
