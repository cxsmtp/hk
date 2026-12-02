// The organisational AI use notice (API: /policies/ai-use-notice; extension: extension/src/ai-use-notice.ts; gateway:
// system_notice on /gateway/llm/intercept and the system prompt of /llm-gateway chat calls).

export const ORGANISATION_PLACEHOLDER = "{Organisation}";
export const GENERIC_ORGANISATION = "your organisation";
export const MAX_NOTICE_CHARS = 8000;

export type AiUseNoticeSettings = {
  tenant_id: string;
  enabled: boolean;
  text: string;
  uses_default_text: boolean;
  default_text: string;
  include_organisation_name: boolean;
  organisation_name: string;
  rendered_text: string;
  updated_by_email: string;
  updated_at: string | null;
};

export type AiUseNoticeBody = {
  enabled: boolean;
  text: string;
  include_organisation_name: boolean;
};

/** The notice as the AI app will receive it ({Organisation} replaced), as the server renders it. */
export function previewNotice(text: string, organisationName: string, includeOrganisationName: boolean, defaultText: string): string {
  const name = includeOrganisationName && organisationName.trim() ? organisationName.trim() : GENERIC_ORGANISATION;
  return (text.trim() || defaultText).split(ORGANISATION_PLACEHOLDER).join(name).trim();
}
