import type { GuideTopic } from "../types";

/** app/services/integration_connector_service.py, app/services/checkmarx_one_service.py, app/services/defender_endpoint_service.py,
 * app/services/connector_test_service.py, app/services/aws_connector_service.py, app/services/microsoft_graph_integration_service.py,
 * app/services/connector_item_service.py, app/services/connector_query_reads.py, Integrations (/integrations), deploy/.env.example.
 * Section ids match PROVIDER_SETUP_GUIDES in integration_connector_service.py: one section per provider (the Microsoft Graph
 * providers share #microsoft-365, Google Workspace and Gmail #google-workspace, Azure OpenAI and Foundry #azure-ai). */
export const integrations: GuideTopic = {
  slug: "integrations",
  title: "Integrations: setting up each connector",
  summary: "Connecting Checkmarx One, Microsoft Defender and 365, Google Workspace, OpenAI, Anthropic, Azure AI, AWS, Slack, Jira, CrowdStrike, Netskope, Zscaler, Okta, ChatGPT Enterprise, GitHub Copilot, Sentinel, Splunk, Vertex AI and the rest step by step: what each needs at the vendor, which permission to grant, and how to tell whether a connector is fetching.",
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
            "What it read is listed under **Fetched items** on its card: findings for Checkmarx One; alerts, incidents, devices, AI apps on endpoints, their vulnerabilities and endpoint alerts for Microsoft Defender; alerts for CrowdStrike; sign-ins and audit records for Microsoft 365; usage buckets for OpenAI and Anthropic; and so on. Each row links to the record at the vendor where the vendor has a page for it.",
            "Audit and usage reads cover the last 7 days and go on page by page; records already fetched are not counted twice. The card says when it last pulled, when it last worked, how many items it fetched and, in plain words, what failed. **Test connection** checks the sign-in and each read one by one and names the permission to grant when one is missing.",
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
          text: "Hawk AI reads Microsoft Defender with one app registration of your own, in two parts. Through **Microsoft Graph** it reads Defender XDR alerts and incidents (Defender for Endpoint, Office 365, Identity and Cloud Apps). Through the **Defender for Endpoint API** (WindowsDefenderATP) it reads your devices, the AI applications installed on them (ChatGPT and Claude desktop, Microsoft Copilot, Cursor, Ollama, LM Studio, GPT4All, AI browser extensions and others), the vulnerabilities of those applications and endpoint alerts. AI applications found on devices appear in discovery as shadow AI. A Microsoft Entra administrator (Application Administrator or higher) does these steps once.",
        },
        {
          kind: "steps",
          items: [
            "Sign in to the Microsoft Entra admin center (or the Azure portal) and open **App registrations** → **New registration**. Name it (for example Hawk AI Defender), choose **Accounts in this organizational directory only**, add the redirect URI Hawk AI shows on Integrations, and press **Register**.",
            "On the new app open **API permissions** → **Add a permission** → **APIs my organization uses**, type `WindowsDefenderATP` and select it. Choose **Application permissions** and tick `Machine.Read.All` (Read all machine profiles), `Software.Read.All` (Read Threat and Vulnerability Management software information), `Vulnerability.Read.All` (Read Threat and Vulnerability Management vulnerability information), `Alert.Read.All` (Read all alerts) and, optionally, `AdvancedQuery.Read.All` (Run advanced queries). Press **Add permissions**.",
            "Again **Add a permission** → **Microsoft Graph** → **Application permissions**: tick `SecurityAlert.Read.All` and `SecurityIncident.Read.All`, and optionally `ThreatHunting.Read.All` (advanced hunting through Microsoft Graph, which Microsoft is moving advanced hunting to). Press **Add permissions**.",
            "Press **Grant admin consent for** your organisation and confirm. Every permission must show a green tick under Status; without consent each read answers 403.",
            "Open **Certificates & secrets** → **Client secrets** → **New client secret**, give it a description and an expiry, press **Add**, and copy the secret's **Value** at once (not its Secret ID: the Value cannot be shown again).",
            "From the app's **Overview** copy the **Application (client) ID** and the **Directory (tenant) ID**.",
            "In Hawk AI open Integrations, choose **Microsoft Defender**, enter the tenant ID, client ID, redirect URI and client secret, pick the **Defender for Endpoint API region** (Global works for every tenant; EU, US, UK, Australia, Switzerland, India or UAE is faster when your Defender data is there; Off reads only the Graph alerts and incidents), and press **Save credentials and verify**.",
            "Select the connector and press **Test connection**: it checks the sign-in, then devices, software inventory, vulnerabilities, endpoint alerts and advanced hunting one by one, and names any permission still missing. The card then shows how many devices, AI apps on endpoints, vulnerabilities, endpoint alerts, alerts and incidents it fetched.",
          ],
        },
        {
          kind: "table",
          head: ["What Hawk AI reads", "Permission", "How often"],
          rows: [
            ["Defender XDR alerts and incidents", "`SecurityAlert.Read.All`, `SecurityIncident.Read.All` (Microsoft Graph)", "Every pull (15 minutes)"],
            ["Devices: name, OS, last seen, health, risk score, exposure", "`Machine.Read.All` (WindowsDefenderATP)", "Every 6 hours"],
            ["AI apps installed on devices and AI browser extensions, with versions", "`Software.Read.All` (WindowsDefenderATP)", "Every 6 hours"],
            ["Vulnerabilities in those AI apps: CVE, severity, number of devices", "`Vulnerability.Read.All` (WindowsDefenderATP)", "Every 6 hours"],
            ["Endpoint alerts updated since the last pull", "`Alert.Read.All` (WindowsDefenderATP)", "Every pull"],
            ["AI domains reached from devices in the last 24 hours, by device and user (optional)", "`ThreatHunting.Read.All` (Microsoft Graph) or `AdvancedQuery.Read.All` (WindowsDefenderATP)", "At most once an hour, one small query"],
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Licence: the Graph alerts and incidents need Microsoft Defender XDR in the tenant. The Defender for Endpoint API needs Defender for Endpoint Plan 1 or Plan 2 (Plan 2 comes with Microsoft 365 E5), Defender for Business (in Microsoft 365 Business Premium) or Defender for Servers, with devices onboarded. Software inventory and vulnerabilities come from Defender Vulnerability Management, which Plan 2 and Defender for Business include and Plan 1 does not. Advanced hunting needs Plan 2: it is not included in Defender for Business.",
        },
        {
          kind: "p",
          text: "When nothing arrives from Defender:",
        },
        {
          kind: "list",
          items: [
            "The card names a permission (for example `Missing Machine.Read.All (WindowsDefenderATP application permission, admin consent)`): add that permission on the app registration as in step 2 or 3 and press **Grant admin consent** again. The other parts keep arriving meanwhile and the card reads **Partly fetching**.",
            "The card says the tenant has no Defender for Endpoint service: the licence above is missing, or nobody has opened the Microsoft Defender portal (https://security.microsoft.com) since it was bought. Open it once, wait for it to finish setting up, and pull again. To read only the Graph alerts and incidents, set the API region to **Off**.",
            "The card says there are no recently seen devices: onboard devices in the Microsoft Defender portal (Settings → Endpoints → Onboarding), and check the API region.",
            "No AI apps on endpoints although people use them: the software inventory is refreshed by Defender a few times a day and read by Hawk AI every 6 hours; Test connection shows whether `Software.Read.All` works.",
            "If it says the secret is wrong or expired (AADSTS7000215, AADSTS7000222), create a new secret, copy its **Value**, and save the credentials again.",
            "`SecurityEvents.Read.All` is not enough: it was for Microsoft's legacy alerts API, which Microsoft retired in 2026.",
            "US Government (GCC, GCC High, DoD) tenants use other Defender for Endpoint addresses, which this connector does not offer yet: choose **Off** there.",
          ],
        },
      ],
    },
    {
      id: "microsoft-365",
      title: "Microsoft Entra ID, Microsoft 365, Teams, SharePoint, Outlook, Office and Power Platform",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "These connectors read through Microsoft Graph with an app registration of your own, signed in as the app (no user). They read sign-ins to AI apps, AI apps added to the tenant (service principals and their consents), directory audit records, SharePoint sites, Teams apps and, for Microsoft 365, the Purview audit records of Copilot and other AI app interactions. They never read mail, files or chat messages.",
        },
        {
          kind: "steps",
          items: [
            "In the Microsoft Entra admin center open App registrations → **New registration** (single tenant). One app can serve all of these connectors.",
            "API permissions → Add a permission → **Microsoft Graph** → **Application permissions**. Add what the connectors you use need: `AuditLog.Read.All` and `Directory.Read.All` (all of them; sign-ins also need a Microsoft Entra ID P1 or P2 licence), `Application.Read.All` (Entra ID: AI apps and their consents), `Sites.Read.All` (Microsoft 365, OneDrive/SharePoint), `Team.ReadBasic.All` and `AppCatalog.Read.All` (Teams), `AuditLogsQuery.Read.All` (Microsoft 365: Purview audit of Copilot and AI apps). Then press **Grant admin consent**.",
            "Certificates & secrets → New client secret; copy its **Value**. Copy the Application (client) ID and Directory (tenant) ID from Overview.",
            "In Hawk AI open Integrations, choose the connector, enter the tenant ID, client ID, redirect URI and secret, and press **Save credentials and verify**. **Test connection** names any permission still missing.",
          ],
        },
        {
          kind: "list",
          items: [
            "Purview audit records arrive with a delay: Hawk AI starts an audit search for Copilot, AI app and connected AI app interactions, and reads its results on the next pull (Microsoft takes minutes to hours to finish a search). Auditing must be on in Microsoft Purview (it is by default).",
            "Teams reads apps installed for the organisation and the list of teams, not chats: Microsoft does not let an app read chats across the tenant without a separate protected-API approval.",
            "AADSTS7000215 or AADSTS7000222: the secret is wrong or expired. Create a new one and update the connector.",
          ],
        },
      ],
    },
    {
      id: "google-workspace",
      title: "Google Workspace and Gmail",
      who: "Super admins",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI reads the Admin console audit reports (admin, Drive, login, OAuth token grants and Gemini in Workspace apps) with a service account that acts as one of your admins. Gmail reads one mailbox's message headers. A pasted access token is not used: it expires after an hour.",
        },
        {
          kind: "steps",
          items: [
            "In the Google Cloud console create (or pick) a project, enable the **Admin SDK API** (and the **Gmail API** for Gmail), then IAM & Admin → Service accounts → Create. Open it → Keys → Add key → **JSON**, and keep the file.",
            "Copy the service account's **unique ID** (client ID). In the Google Admin console open Security → Access and data control → API controls → **Manage Domain Wide Delegation** → Add new: the client ID and the scope `https://www.googleapis.com/auth/admin.reports.audit.readonly` (Gmail: `https://www.googleapis.com/auth/gmail.readonly`).",
            "In Hawk AI choose **Google Workspace** (or **Gmail**), enter the email of a super admin (or an admin with the Reports privilege) to act as (for Gmail, the mailbox to read), paste the whole JSON file, and create the connector.",
          ],
        },
        {
          kind: "list",
          items: [
            "unauthorized_client: the delegation above is missing or lists another scope or client ID.",
            "Gemini in Workspace apps audit logs exist only for activity since June 2025, and only on editions that include Gemini.",
          ],
        },
      ],
    },
    {
      id: "openai",
      title: "OpenAI",
      who: "Organization owners",
      blocks: [
        {
          kind: "steps",
          items: [
            "At platform.openai.com open Settings → Organization → **Admin keys** and create one (`sk-admin-…`). Project keys (`sk-proj-…`) cannot read usage, costs or audit logs.",
            "For the audit log, an owner turns on **Audit logging** under Settings → Organization → Data controls; until then the audit read answers that it is off.",
            "In Hawk AI choose **OpenAI**, paste the admin key and create the connector. It reads completions and embeddings usage, costs, audit log events, users and projects.",
          ],
        },
      ],
    },
    {
      id: "anthropic",
      title: "Anthropic (Claude Console)",
      who: "Organization admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the Claude Console open Settings → **Admin keys** and create one (`sk-ant-admin01-…`). Only organization admins can, and only for organizations (not individual accounts). A regular API key cannot read the Admin API.",
            "In Hawk AI choose **Anthropic**, paste the admin key and create the connector. It reads message usage by model and workspace, costs, workspaces, API keys and users.",
          ],
        },
      ],
    },
    {
      id: "azure-ai",
      title: "Azure OpenAI and Microsoft Foundry",
      who: "Azure subscription owners",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI lists your Azure OpenAI and Foundry resources, their model deployments, content filter policies and Foundry projects through Azure Resource Manager. It sends no prompts, so a resource API key is not used.",
        },
        {
          kind: "steps",
          items: [
            "Create an app registration in Microsoft Entra (as for Microsoft 365) and a client secret. It needs no Graph permission.",
            "In the Azure portal open the subscription that holds the resources → Access control (IAM) → Add role assignment → **Reader** (or Cognitive Services User) → the app.",
            "In Hawk AI choose **Azure OpenAI** or **Microsoft Foundry**, enter the tenant ID, client ID, client secret and subscription ID, and create the connector.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Foundry agents are not read: they are listed only from each project's own endpoint with a separate data-plane role.",
        },
      ],
    },
    {
      id: "aws",
      title: "AWS (Bedrock and CloudTrail)",
      who: "AWS account admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "In IAM create a user for Hawk AI with an access key, and attach the policy below (IAM → Policies → Create policy → JSON). Do not rely on the managed policies `AWSCloudTrail_ReadOnlyAccess` and `AmazonBedrockReadOnly`: neither grants `iam:ListRoles`.",
            "To read with a role instead (for example one per account): create a role with the policy below whose trust policy lets the Hawk AI user assume it with an external ID (`sts:ExternalId`), and allow the user `sts:AssumeRole` on that role. Enter the role ARN and the external ID on the connector.",
            "In Hawk AI choose **AWS**, enter the regions your Bedrock and CloudTrail are in (several separated by commas), the access key ID and secret (and the session token for temporary credentials), and create the connector.",
            "The first pull reads CloudTrail management events of the last 7 days (Bedrock calls among them) in each region; later pulls read what is new since. It also reads IAM roles, whether Bedrock invocation logging is on, and your Bedrock guardrails. A 403 names the action the policy lacks.",
          ],
        },
        {
          kind: "code",
          caption: "IAM policy for the Hawk AI user or role",
          lines: [
            "{",
            "  \"Version\": \"2012-10-17\",",
            "  \"Statement\": [",
            "    {",
            "      \"Sid\": \"HawkAIRead\",",
            "      \"Effect\": \"Allow\",",
            "      \"Action\": [",
            "        \"cloudtrail:LookupEvents\",",
            "        \"iam:ListRoles\",",
            "        \"bedrock:GetModelInvocationLoggingConfiguration\",",
            "        \"bedrock:ListGuardrails\"",
            "      ],",
            "      \"Resource\": \"*\"",
            "    }",
            "  ]",
            "}",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "CloudTrail LookupEvents returns management events only. Bedrock Agents, knowledge bases and flows (InvokeAgent, Retrieve and the like) are data events: they reach CloudTrail only after you add data event selectors for them to a trail (CloudTrail → Trails → Data events, resource types such as AWS::Bedrock::AgentAlias and AWS::Bedrock::KnowledgeBase), and are then read from that trail's logs, not by this connector. A streamed Bedrock call is counted once.",
        },
      ],
    },
    {
      id: "slack",
      title: "Slack",
      who: "Enterprise Org Owners",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI reads Slack's Audit Logs API: apps and bots installed or approved, AI-related app activity and admin changes. Slack offers it on Enterprise plans only, with a user token of the Org Owner.",
        },
        {
          kind: "steps",
          items: [
            "At api.slack.com/apps create an app, add the **user** token scope `auditlogs:read`, and enable distribution so it can be installed on the organization.",
            "The **Org Owner** installs it at the organization level (not on a single workspace), and copies the user OAuth token (`xoxp-…`).",
            "In Hawk AI choose **Slack**, paste the token and create the connector. Bot tokens (`xoxb-…`) are refused: they cannot read audit logs.",
          ],
        },
      ],
    },
    {
      id: "jira",
      title: "Jira Cloud",
      who: "Jira administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "Pick an Atlassian account with the **Administer Jira** global permission (needed for audit records) and create an API token at id.atlassian.com → Security → API tokens.",
            "In Hawk AI choose **Jira**, enter your site (https://acme.atlassian.net), the account's email and the API token, and create the connector. It reads audit records, permission schemes and projects.",
          ],
        },
      ],
    },
    {
      id: "crowdstrike",
      title: "CrowdStrike Falcon",
      who: "Falcon administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the Falcon console open Support and resources → **API clients and keys** → Create API client, with the scopes **Alerts: Read**, **Incidents: Read** and **Hosts: Read**. Copy the client ID and secret.",
            "In Hawk AI choose **CrowdStrike**, pick the cloud your console is on (US-1, US-2, EU-1, US-GOV-1 or US-GOV-2), enter the client ID and secret, and create the connector.",
            "A 403 names the missing scope. The older detections API was retired by CrowdStrike in 2025; Hawk AI reads alerts.",
          ],
        },
      ],
    },
    {
      id: "netskope",
      title: "Netskope",
      who: "Netskope administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the Netskope tenant open Settings → Tools → **REST API v2** → New token, and allow Read on `/api/v2/events/dataexport/events/application`, `/api/v2/events/dataexport/events/alert` and `/api/v2/events/dataexport/events/audit`.",
            "In Hawk AI choose **Netskope**, enter your tenant address (acme.goskope.com) and the token, and create the connector.",
            "Each pull follows Netskope's data-export iterators (indexes named `hawkai_…`) until a page is not full, waiting as long as Netskope asks between calls. Test connection uses `hawkaitest_…` indexes and the 5-minute health check `hawkaihealth_…`, so neither moves the pull's position. Do not reuse these index names in other tools.",
          ],
        },
      ],
    },
    {
      id: "zscaler",
      title: "Zscaler Internet Access",
      who: "Zscaler administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "Your tenant must be on **ZIdentity** (OneAPI). In the ZIdentity admin portal open Integration → **API Clients** → Add API client, with a ZIA role that can read URL filtering and firewall policies. Copy the client ID and secret.",
            "In Hawk AI choose **Zscaler**, enter the vanity domain (acme for acme.zslogin.net), the client ID and secret, and create the connector. It reads URL filtering rules, firewall rules and custom URL categories.",
          ],
        },
        {
          kind: "note",
          tone: "warn",
          text: "The legacy ZIA API key with admin username and password is not supported.",
        },
      ],
    },
    {
      id: "okta",
      title: "Okta",
      who: "Super admins",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI reads the System Log for sign-ins to AI apps (single sign-on events whose app is ChatGPT, Claude, Copilot, Gemini and the like) and for admin events (apps, OAuth grants, policies and admin roles changed), page by page from where the last pull stopped, and lists the AI apps in your app catalogue. It waits when Okta says its rate limit is spent.",
        },
        {
          kind: "steps",
          items: [
            "Preferred, an **API service app**: in the Admin Console open Applications → Applications → **Create App Integration** → **API Services**, name it Hawk AI and save. Copy its **Client ID**.",
            "On the app's **General** tab under Client Credentials press Edit, choose **Public key / Private key**, then **Add key** → **Generate new key**. Copy the private key (**PEM**) now: Okta shows it once. Press Done and Save. If **Require Demonstrating Proof of Possession (DPoP) header in token requests** is ticked, clear it: Hawk AI does not send DPoP proofs.",
            "On the **Okta API Scopes** tab press **Grant** next to `okta.logs.read` and `okta.apps.read`. On **Admin roles** assign the **Read-only Administrator** role (Okta asks service apps for a role as well as scopes).",
            "Or an **API token**: sign in as an admin with the Read-only Administrator role, open Security → API → **Tokens** → Create token. It acts with that admin's role and stops working if the admin is deactivated.",
            "In Hawk AI choose **Okta**, enter your Okta domain (`acme.okta.com`, without `-admin`), choose how it signs in and paste the token, or the client ID and private key. Press **Create connector and pull**, then **Test connection**.",
          ],
        },
        {
          kind: "list",
          items: [
            "invalid_scope: the scopes are not granted on the app's Okta API Scopes tab. 403 on the System Log: the role or the `okta.logs.read` scope is missing.",
            "A custom domain (`login.acme.com`) also needs its address in `OUTBOUND_DESTINATION_ALLOWLIST`, for example `{\"monitoring:okta\": [\"https://login.acme.com\"]}`; `okta.com`, `oktapreview.com`, `okta-emea.com` and `okta-gov.com` are allowed already.",
          ],
        },
      ],
    },
    {
      id: "chatgpt-enterprise",
      title: "ChatGPT Enterprise",
      who: "Workspace owners",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI reads the workspace's members, custom GPTs, conversation metadata (title, owner, when) and audit log through OpenAI's Compliance API. Message text is read only if you turn on **Check message text for sensitive data**: it is checked on this server by the same detection as the gateway and only what was found (the kinds of data, categories and a score) is kept, never the text.",
        },
        {
          kind: "steps",
          items: [
            "The Compliance API is for ChatGPT Enterprise and Edu workspaces. The workspace owner asks OpenAI to enable it (through the account team, or in the ChatGPT admin console under Settings → **Compliance API** where it is offered).",
            "Create the **Compliance API key** where OpenAI's instructions for your workspace say: an API key of the API platform organization linked to the workspace, with compliance read access. A regular API key or an Admin key is refused.",
            "Copy the **Workspace ID** from the ChatGPT admin console → Settings → Workspace → General.",
            "In Hawk AI choose **ChatGPT Enterprise**, enter the workspace ID and the key, and choose whether to check message text. Turn that on only where your policy and works-council agreements allow reading employees' conversations.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Not yet checked against a live workspace: if one read answers 404 (most likely the audit log), the card says so and the other reads still arrive. Tell support what your Compliance API documentation names for it.",
        },
      ],
    },
    {
      id: "github-copilot",
      title: "GitHub Copilot",
      who: "Organization owners",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI reads the organization's Copilot seat assignments (who has a seat and when they last used it), the daily usage metrics, and the Copilot events of the organization audit log (seat assignments and policy changes), page by page. It waits out GitHub's rate limits.",
        },
        {
          kind: "steps",
          items: [
            "Preferred, a **GitHub App**: the organization → Settings → Developer settings → **GitHub Apps** → New GitHub App. Untick Webhook. Under **Organization permissions** set **GitHub Copilot Business** to Read-only and **Administration** to Read-only (for the audit log). Create it, note the **App ID**, and under **Private keys** press **Generate a private key** (a .pem file downloads).",
            "On the app's page press **Install App** and install it on the organization.",
            "Or a **fine-grained token**: github.com → Settings → Developer settings → Fine-grained tokens → Generate. Resource owner: the organization; Organization permissions **GitHub Copilot Business** and **Administration**: Read-only. Its owner must be an organization owner, and the organization may need to approve it.",
            "For metrics, an owner turns on **Copilot Metrics API access** (organization Settings → Copilot → Policies). GitHub reports metrics only for organizations with five or more active Copilot users.",
            "In Hawk AI choose **GitHub Copilot**, enter the organization's name and the App ID and private key (or the token), and create the connector.",
          ],
        },
        {
          kind: "list",
          items: [
            "404 on seats: GitHub hides an organization from a token that may not read it; check the token's resource owner and permissions, and that the organization has Copilot Business or Enterprise.",
            "404 on the audit log: the audit log API is only on **GitHub Enterprise Cloud**; seats and metrics still arrive.",
          ],
        },
      ],
    },
    {
      id: "sentinel-and-splunk",
      title: "Microsoft Sentinel and Splunk as sources",
      who: "SIEM administrators",
      blocks: [
        {
          kind: "p",
          text: "These connectors read AI-related events out of your SIEM into Hawk AI (to send Hawk AI's own audit log to a SIEM, see [Alerts and SIEM](/settings/guide/alerts-and-siem)). Each pull runs your saved query over the time since the last pull, so an event is read once; if a pull reaches 5,000 rows, the next one carries on from there.",
        },
        {
          kind: "steps",
          items: [
            "**Sentinel**: in the Entra admin center register an app (App registrations → New registration), and under Certificates & secrets create a client secret; copy its **Value**. Note the Directory (tenant) ID and Application (client) ID.",
            "In the Azure portal open the **Log Analytics workspace** of Microsoft Sentinel → Access control (IAM) → Add role assignment → **Log Analytics Reader** (or Microsoft Sentinel Reader) → the app. Copy the **Workspace ID** from the workspace's Overview.",
            "In Hawk AI choose **Microsoft Sentinel (source)**, enter the workspace ID, tenant ID, client ID and secret, and optionally your own KQL. Without one Hawk AI runs a query over SigninLogs (AI apps), OfficeActivity (Copilot and AI app interactions) and CommonSecurityLog (traffic to AI services); tables your workspace lacks are skipped. Your query must keep the `TimeGenerated` column.",
            "**Splunk**: Settings → **Tokens** → New Token for a user whose role has the `search` capability and may read the indexes your search names (Settings → Roles → Indexes). Turn on token authentication if Splunk asks.",
            "Hawk AI talks to the REST API on the management port: `https://<host>:8089` (Splunk Cloud: `https://<stack>.splunkcloud.com:8089`, after Splunk opens the REST API to this server's address). Add that address to `OUTBOUND_DESTINATION_ALLOWLIST`, for example `{\"monitoring:splunk\": [\"https://splunk.acme.com:8089\"]}`, and restart.",
            "In Hawk AI choose **Splunk (source)**, enter the address, the token and optionally your own search (without one: events naming AI services' domains in any index). If port 8089 has its own certificate, paste it or its CA.",
          ],
        },
        {
          kind: "list",
          items: [
            "403 from Sentinel: the app lacks Log Analytics Reader on that workspace. 400: the card shows Sentinel's own words about the query; fix it in the workspace's Logs blade first.",
            "Searches that write or send (`collect`, `outputlookup`, `sendemail`, `delete`, `script`…) are refused: a connector only reads.",
          ],
        },
      ],
    },
    {
      id: "vertex-ai",
      title: "Google Vertex AI",
      who: "Google Cloud project owners",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI lists the Vertex AI endpoints and models of one project and region and reads Vertex AI's Cloud Audit Logs (who created, deployed or changed what; and prediction calls where Data Access logs are on), page by page from where the last pull stopped.",
        },
        {
          kind: "steps",
          items: [
            "In the Google Cloud console make sure the **Vertex AI API** is enabled in the project (APIs & Services → Enabled APIs).",
            "IAM & Admin → Service accounts → **Create service account** (or use the one your server runs as). Grant it, on the project, **Vertex AI Viewer** (`roles/aiplatform.viewer`) and **Logs Viewer** (`roles/logging.viewer`); add **Private Logs Viewer** (`roles/logging.privateLogViewer`) to read Data Access logs.",
            "To see prediction calls, turn on Data Access audit logs for Vertex AI: IAM & Admin → Audit Logs → Vertex AI API → Data Read.",
            "With a key: the service account → Keys → Add key → **JSON**. With **workload identity** (Hawk AI runs on a Compute Engine VM, GKE with Workload Identity or Cloud Run): no key; the server's own service account needs the roles above.",
            "In Hawk AI choose **Google Vertex AI**, enter the project ID (not its name) and the region (for example `us-central1`), choose how it signs in, paste the JSON key if you use one, and create the connector.",
          ],
        },
      ],
    },
    {
      id: "gemini",
      title: "Google Gemini API",
      who: "Google Cloud project owners",
      blocks: [
        {
          kind: "steps",
          items: [
            "In Google AI Studio (aistudio.google.com) press **Get API key** and create a key in the Google Cloud project you want to watch (or copy an existing key of that project).",
            "In Hawk AI choose **Google Gemini**, paste the key under **Gemini API key** and create the connector.",
            "It lists the models the key can call (`/v1beta/models`) and the files uploaded to the Gemini API in that project (`/v1beta/files`). A key of another project shows that project's files.",
          ],
        },
      ],
    },
    {
      id: "fortinet",
      title: "Fortinet FortiGate",
      who: "FortiGate administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "On the FortiGate create an admin profile that can read **Log & Report** and **Firewall**, then System → Administrators → Create New → **REST API Admin** with that profile. Copy the API key shown once.",
            "In Hawk AI choose **Fortinet**, enter the FortiGate address (`https://<FortiGate>:<admin port>`), the REST API administrator key, the VDOM (empty is `root`) and where the FortiGate keeps its logs (memory, disk or FortiAnalyzer), and create the connector.",
            "It reads system event logs, firewall policies and application-control logs. If the FortiGate has its own certificate, paste it (or the private CA that signed it): it is then the only certificate trusted for that address.",
          ],
        },
        {
          kind: "note",
          tone: "warn",
          text: "The FortiGate's address must be in `OUTBOUND_DESTINATION_ALLOWLIST`, and Hawk AI sends credentials only to public addresses.",
        },
      ],
    },
    {
      id: "cyberark",
      title: "CyberArk",
      who: "CyberArk Vault administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "Make the user Hawk AI signs in as a member of each Safe to monitor, with the Safe permission **List accounts**.",
            "**Privilege Cloud**: in Identity Administration create a service user (Users → Add user → **Is OAuth confidential client**) and copy its name and password. Note your Identity tenant (Settings → Customization → Tenant URLs: `https://<tenant ID>.id.cyberark.cloud`).",
            "**Self-hosted PVWA**: use a CyberArk user (CyberArk authentication) and its password, or a session token you issue yourself.",
            "In Hawk AI choose **CyberArk**, pick Privilege Cloud or Self-hosted, enter the address (`https://<subdomain>.privilegecloud.cyberark.cloud` or your PVWA), the Identity tenant for Privilege Cloud, and the user and password, and create the connector. It reads accounts and Safes, every page.",
          ],
        },
      ],
    },
    {
      id: "sailpoint",
      title: "SailPoint",
      who: "SailPoint administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "**Identity Security Cloud (IdentityNow)**: sign in as a user who may read identities, access requests and roles, open Preferences → **Personal Access Tokens** → New Token, with the scopes `idn:public-identity:read`, `idn:access-request-status:read` and `idn:role-unchecked:read` (or `sp:scopes:all`). Copy the client ID and secret.",
            "**IdentityIQ**: use an account that may read the SCIM 2.0 API (users, roles, entitlements, accounts and task results).",
            "In Hawk AI choose **SailPoint**, pick the product, enter the API address (`https://<tenant>.api.identitynow.com`, or `https://<server>/identityiq/scim/v2`) and the token's client ID and secret (or the IdentityIQ user and password), and create the connector. Every page is read.",
          ],
        },
      ],
    },
    {
      id: "akamai",
      title: "Akamai API Security",
      who: "Akamai Control Center administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "In Akamai Control Center open Identity & access → **API clients** → Create API client, with **Application Security: READ-ONLY**. For security events also give it **SIEM: READ-WRITE** (Akamai's requirement for reading events).",
            "Copy the client's credentials: host (`https://akab-….luna.akamaiapis.net`), client token, client secret and access token.",
            "For security events, turn on the SIEM integration for a security configuration (Security Configurations → the configuration → SIEM integration) and note its ID.",
            "In Hawk AI choose **Akamai API Security**, enter the host, the three credentials and, optionally, the security configuration's ID, and create the connector. It reads security configurations, their policies and, with the ID, security events of the last 12 hours. Requests are signed with EdgeGrid.",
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
            "Not allowed to send credentials to an address: vendor addresses (atlassian.net, goskope.com, zslogin.net, zsapi.net, amazonaws.com, cyberark.cloud, identitynow.com, akamaiapis.net, okta.com, googleapis.com, api.github.com, api.chatgpt.com, api.loganalytics.io and the CrowdStrike clouds) are allowed already. A self-hosted service (Jira Data Center, Fortinet, CyberArk PVWA, Splunk, an Okta custom domain, a Checkmarx One private cloud) needs its address in `OUTBOUND_DESTINATION_ALLOWLIST`, as the card's message shows. Add it to `deploy/.env` and run `sudo deploy/install.sh`; with the single-container install give it with `-e` once.",
            "401 or refused sign-in: the credentials are wrong, expired or for another tenant. 403: the credentials work but lack the permission the message names.",
          ],
        },
      ],
    },
  ],
};
