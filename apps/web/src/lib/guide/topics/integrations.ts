import type { GuideTopic } from "../types";

/** app/services/integration_connector_service.py, app/services/checkmarx_one_service.py, app/services/connector_test_service.py,
 * app/services/connector_item_service.py, Integrations (/integrations), deploy/.env.example. */
export const integrations: GuideTopic = {
  slug: "integrations",
  title: "Integrations: Checkmarx One, Microsoft Defender and other connectors",
  summary: "Connecting Checkmarx One and Microsoft Defender step by step, what each needs on the vendor's side, and how to tell whether a connector is fetching.",
  sections: [
    {
      id: "how-connectors-work",
      title: "How a connector fetches",
      blocks: [
        {
          kind: "list",
          items: [
            "A connector signs in with credentials you create at the vendor, and reads. It never changes anything there.",
            "It pulls when you create it, every 15 minutes after that, and whenever you press **Run live evaluation** on its card under Integrations.",
            "What it read is listed under **Fetched items** on its card: findings, projects and scans for Checkmarx One; alerts and incidents for Microsoft Defender. Each row links to the record at the vendor.",
            "The card says when it last pulled, when it last worked, how many items it fetched and, in plain words, what failed. **Test connection** checks the sign-in and each read one by one and names the permission to grant when one is missing.",
            "Credentials are stored encrypted on this server and never shown again. To change them, select the connector, fill in the form for the same provider and press **Update** under it.",
          ],
        },
      ],
    },
    {
      id: "checkmarx-one",
      title: "Checkmarx One",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI reads every project, its latest completed scan and that scan's results (SAST, SCA, IaC), page by page. You need your tenant name, your region and either an API key or an OAuth client.",
        },
        {
          kind: "steps",
          items: [
            "In Checkmarx One, find your **tenant name**: the word after `/auth/realms/` in the address of the sign-in page (also shown under Settings → Identity and Access Management).",
            "Find your **region** from the address you open Checkmarx One at: `ast.checkmarx.net` is US, `us.ast.checkmarx.net` US2, `eu.ast.checkmarx.net` EU, `eu-2.ast.checkmarx.net` EU2, `deu.ast.checkmarx.net` Germany, `anz.ast.checkmarx.net` Australia & New Zealand, `ind.ast.checkmarx.net` India, `sng.ast.checkmarx.net` Singapore, `mea.ast.checkmarx.net` UAE.",
            "Create an **API key**: Settings → Identity and Access Management → API Keys → Generate. Give the user who owns it read access: the `ast-viewer` role, or at least `view-projects`, `view-scans` and `view-results`. Or create an **OAuth client** (Settings → Identity and Access Management → OAuth Clients) with the same roles and copy its client ID and secret.",
            "In Hawk AI open Integrations, choose **Checkmarx One** as the provider, pick the region, enter the tenant name and the API key (or the client ID and secret), and press **Create connector and pull**.",
            "The card then says how many findings, projects and scans it fetched. If it says the key was refused, the key is expired or for another tenant or region; if it says 403, the key's user lacks one of the roles above.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "An API key already says which region and tenant it belongs to: Hawk AI uses that when the region or tenant name entered does not match it.",
        },
      ],
    },
    {
      id: "microsoft-defender",
      title: "Microsoft Defender",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI reads Microsoft Defender XDR alerts and incidents (Defender for Endpoint, Office 365, Identity and Cloud Apps) through the Microsoft Graph security API, with an app registration of your own. A Microsoft Entra administrator does these steps once.",
        },
        {
          kind: "steps",
          items: [
            "In the Microsoft Entra admin center open App registrations → **New registration**. Name it (for example Hawk AI Defender), single tenant, and add the redirect URI Hawk AI shows on Integrations.",
            "On the new app open API permissions → Add a permission → **Microsoft Graph** → **Application permissions**, and add `SecurityAlert.Read.All` and `SecurityIncident.Read.All`. Then press **Grant admin consent** for your organisation. Without consent every read answers 403.",
            "Open Certificates & secrets → New client secret, and copy the secret's **Value** (not its ID) at once.",
            "Copy the **Application (client) ID** and the **Directory (tenant) ID** from the app's Overview.",
            "In Hawk AI open Integrations, choose **Microsoft Defender**, enter the tenant ID, client ID, redirect URI and client secret, and press **Save credentials and verify**. The card says how many alerts and incidents it fetched.",
          ],
        },
        {
          kind: "list",
          items: [
            "`SecurityEvents.Read.All` is not enough: it was for Microsoft's legacy alerts API, which Microsoft retired in 2026.",
            "If the card names `SecurityIncident.Read.All` or `SecurityAlert.Read.All`, that permission is missing or not consented; alerts still arrive when only incidents are refused, and the other way round.",
            "If it says the secret is wrong or expired (AADSTS7000215, AADSTS7000222), create a new secret and update the connector.",
            "Defender data only appears once Microsoft Defender XDR is turned on for the tenant and has alerts.",
          ],
        },
      ],
    },
    {
      id: "when-nothing-arrives",
      title: "When a connector fetches nothing",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "Select the connector under Integrations and press **Test connection**. Each step says what it checked.",
            "Could not connect, or a certificate not trusted: this server cannot reach the vendor. Set the company proxy and trust its certificate on [Settings → Network & proxy](/settings/network); see [Network, proxy and trusted certificates](/settings/guide/network#proxy).",
            "Not allowed to send credentials to an address: a connector to a service on your own address (Jira Cloud, Fortinet, Netskope, Zscaler, Akamai, CyberArk, Azure OpenAI, SailPoint, a Checkmarx One private cloud) needs that address in `OUTBOUND_DESTINATION_ALLOWLIST`, as the card's message shows. Add it to `deploy/.env` and run `sudo deploy/install.sh`; with the single-container install give it with `-e` once.",
            "401 or refused sign-in: the credentials are wrong, expired or for another tenant. 403: the credentials work but lack the permission the message names.",
          ],
        },
      ],
    },
  ],
};
