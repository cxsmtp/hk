"use client";

import { AppShell } from "@/components/app-shell";
import { M365AgentAccess } from "@/components/integrations/m365-agent-access";

/** Integrations → Microsoft 365: which apps and AI agents can reach OneDrive / SharePoint files, and revoking them. */
export default function Microsoft365IntegrationPage() {
  return (
    <AppShell>
      <M365AgentAccess />
    </AppShell>
  );
}
