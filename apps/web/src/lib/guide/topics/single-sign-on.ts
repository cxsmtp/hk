import type { GuideTopic } from "../types";

/**
 * app/services/saml_service.py, app/services/scim_service.py, app/services/idp_groups.py, app/api/routers/sso.py,
 * app/api/routers/scim.py.
 */
export const singleSignOn: GuideTopic = {
  slug: "single-sign-on",
  title: "SAML single sign-on and SCIM provisioning",
  summary: "A workspace's own SAML 2.0 identity provider, enforcing single sign-on, SCIM 2.0 provisioning, and identity provider groups mapped to teams and roles: with the steps for Okta, Microsoft Entra ID, Google Workspace and JumpCloud.",
  sections: [
    {
      id: "overview",
      title: "What it does",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "Each workspace can use its own identity provider. Everything is set in the console, nothing in `deploy/.env`:",
        },
        {
          kind: "list",
          items: [
            "**SAML 2.0 sign-in**: people press **Sign in with SSO** on the sign-in page and type their work email; its domain finds the workspace. Sign-in may start at the identity provider too (its app tile), when allowed. Set on [Settings → Single sign-on](/settings/sso).",
            "**SCIM 2.0 provisioning**: the identity provider adds, changes and deactivates people and groups. Set on [Settings → Provisioning (SCIM)](/settings/provisioning).",
            "**Group mappings**: a group in the identity provider puts its members in a Hawk AI team and gives them a role, so the policies scoped to that team apply to them.",
            "**Enforce single sign-on**: passwords are refused for everyone but one break-glass Owner.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "OpenID Connect, set for the whole server, is described in [People, roles and sign-in](/settings/guide/people-and-access#single-sign-on). A workspace can use both.",
        },
      ],
    },
    {
      id: "saml",
      title: "Setting up SAML",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "Open [Settings → Single sign-on](/settings/sso). The panel **This service, for the identity provider (SAML)** shows the values the identity provider asks for: the **Entity id** (also called Audience or Identifier), the **ACS URL** (Reply URL or Single sign-on URL), the metadata address and the NameID format (email address).",
            "In the identity provider, add Hawk AI as a SAML application with those values. Have it sign the assertion with RSA-SHA256, and send three attributes: `email`, `name` and `groups`. Do not turn on assertion encryption.",
            "Back in Hawk AI, import the identity provider's metadata: give its https address, or paste its XML. This fills in its entity id, sign-in address and signing certificate. They can also be typed in.",
            "Fill in the email domains of your organisation (such as example.com): the sign-in page uses them to find this workspace.",
            "Press **Test sign-in**. You sign in at the identity provider and come back to the page, which shows what it sent: the email, the name, the groups and the attributes. Nobody is signed in or changed by a test.",
            "When the test works, tick **SAML sign-in is on** and save.",
          ],
        },
        {
          kind: "table",
          head: ["Setting", "What it does"],
          rows: [
            ["What must be signed", "The assertion (recommended, and what most identity providers do), the whole response, or both. An answer without the signature asked for is refused."],
            ["Allow sign-in started at the identity provider", "Off: only sign-ins started from Hawk AI's sign-in page are accepted. On: the identity provider's app tile works too."],
            ["Email, name and groups attributes", "Empty: the usual names are read (email, emailaddress, name, displayname, groups, memberOf and Microsoft's claim names). The email may also come as an email NameID."],
            ["Add people on their first SAML sign-in", "Someone not yet in the workspace is added at their first sign-in, with the role chosen (never Owner or Admin), but only with an email at one of the domains listed. Off: only people already in the workspace can sign in."],
          ],
        },
        {
          kind: "p",
          text: "Hawk AI checks every answer: the signature against the certificate imported (SHA-1 is refused), that it is for this workspace (Audience, Recipient, Destination), that it is in date (NotBefore and NotOnOrAfter, with two minutes allowed for clocks that differ), that it answers the sign-in this browser started (InResponseTo, within ten minutes), and that it holds exactly one assertion, signed where it stands, so that a signed assertion cannot be wrapped in another. Each assertion is accepted once. Encrypted assertions are not supported.",
        },
        {
          kind: "note",
          tone: "warn",
          text: "When the identity provider changes its signing certificate, import its metadata again (or paste the new certificate) before the old one expires, and run **Test sign-in** again. Up to four certificates can be kept while they change over.",
        },
      ],
    },
    {
      id: "enforce",
      title: "Enforcing single sign-on, and the break-glass Owner",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "Make sure single sign-on works: SAML on and **Test sign-in** passed, or OpenID Connect set up for the workspace.",
            "Under **Enforce single sign-on**, choose the **break-glass Owner**: an Owner with a password of their own. Turn two-step sign-in on for that account and keep its password somewhere safe.",
            "Tick **Everyone else signs in with single sign-on** and save.",
          ],
        },
        {
          kind: "p",
          text: "From then on, a password sign-in by anyone else in the workspace is refused with **Your organisation signs in with single sign-on**; the refusal is only shown to someone who typed the right password, and it is written to the audit log. The break-glass Owner is never deactivated by SCIM. If the identity provider is down, the break-glass Owner signs in with their password and can turn enforcement off.",
        },
      ],
    },
    {
      id: "scim",
      title: "Setting up SCIM provisioning",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "Open [Settings → Provisioning (SCIM)](/settings/provisioning) and press **Make a token**. Copy the token: it is shown once, and Hawk AI keeps only a hash of it.",
            "In the identity provider, give the **Base URL** shown on the page (it ends in /scim/v2) and the token, sent as a bearer token in the Authorization header.",
            "Use the work email as the user name (userName). Turn on creating, updating and deactivating people, and pushing groups.",
          ],
        },
        {
          kind: "list",
          items: [
            "Each workspace has its own tokens, at most ten. Each shows when it was last used; revoke one and it stops working at once. Making and revoking tokens is written to the audit log, and so is every change SCIM makes.",
            "Supported: Users and Groups, ServiceProviderConfig, ResourceTypes and Schemas; filters with eq on userName, externalId, displayName and active (joined with and); paging with startIndex and count (at most 200 a page); POST, PUT, PATCH and DELETE. PATCH takes Okta's and Microsoft Entra ID's forms: Replace written with a capital, values without a path, and members added and removed. Bulk requests, sorting and ETags are not supported.",
            "Deactivating a person (active false) or deleting them turns them off here: their console sessions end at once and their browser extension sign-ins are revoked. Nothing they did is deleted. Someone who also belongs to another workspace loses only this workspace; their role and team come back if they are turned on again.",
            "The last Owner of a workspace is never deactivated by SCIM.",
          ],
        },
      ],
    },
    {
      id: "groups",
      title: "Identity provider groups, teams and roles",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "On [Settings → Provisioning (SCIM)](/settings/provisioning), map a group of the identity provider to a team made in [Settings → Teams](/settings/teams), to a role, or to both. Groups come from SCIM, and from the groups attribute or claim at each SAML or OpenID Connect sign-in.",
        },
        {
          kind: "list",
          items: [
            "A person in several mapped groups gets the strongest of their roles, and the team of the mapping with the lowest priority number.",
            "Leaving every mapped group takes the team and the role back, unless someone has changed them by hand since.",
            "No mapping gives the Owner role, and an Owner's role is never changed by one. Only someone who may give a role can map a group to it.",
            "A policy rule scoped to a team applies to everyone the mappings put in that team, and in the teams below it. A rule can also name an identity provider group directly, as `idp:<group>`.",
          ],
        },
      ],
    },
    {
      id: "okta",
      title: "Okta",
      who: "Okta administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the Okta Admin Console, open Applications, Create App Integration, and choose **SAML 2.0**.",
            "Single sign-on URL: the ACS URL. Audience URI (SP Entity ID): the Entity id. Name ID format: EmailAddress. Application username: Email.",
            "Attribute statements: `email` as user.email and `name` as user.displayName. Group attribute statement: `groups`, with a filter such as Matches regex .* (or only the groups you mean to map).",
            "Finish, then copy the **Metadata URL** from the Sign On tab and import it in Hawk AI. Assign the people or groups, and run **Test sign-in**.",
            "For SCIM: on the General tab, set Provisioning to **SCIM**. On the Provisioning tab: SCIM connector base URL is the Base URL; unique identifier field for users is userName; supported actions: push new users, push profile updates and push groups; authentication mode **HTTP Header**, with the token. Test, save, then under To App enable Create Users, Update User Attributes and Deactivate Users.",
            "On the Push Groups tab, push the groups you map in Hawk AI.",
          ],
        },
      ],
    },
    {
      id: "entra-id",
      title: "Microsoft Entra ID",
      who: "Entra ID administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the Entra admin center, open Enterprise applications, New application, **Create your own application**, and choose the non-gallery option.",
            "Single sign-on, **SAML**: Identifier (Entity ID) is the Entity id; Reply URL (Assertion Consumer Service URL) is the ACS URL.",
            "Attributes & Claims: the email address and name claims Entra sends by default are read as they are. Add a group claim (Groups assigned to the application is the usual choice). Entra sends each group's object id: map that id in Hawk AI, or choose to send the group's name where Entra offers it.",
            "Copy the **App Federation Metadata Url** and import it in Hawk AI. Assign users and groups to the application, and run **Test sign-in**.",
            "For SCIM: Provisioning, mode **Automatic**. Tenant URL is the Base URL, Secret Token is the token. Test Connection, then save.",
            "Under Mappings, keep userName mapped from the user principal name or the mail attribute, as long as it is the work email. Turn provisioning on; Entra provisions every 40 minutes or so.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "When a person is removed from the application, Entra first sets them inactive, then deletes them later: both turn them off in Hawk AI.",
        },
      ],
    },
    {
      id: "google-workspace",
      title: "Google Workspace (SAML)",
      who: "Google Workspace super administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the Google Admin console, open Apps, Web and mobile apps, Add app, **Add custom SAML app**.",
            "On the Google Identity Provider details page, download the metadata, and import the file's XML in Hawk AI.",
            "Service provider details: ACS URL and Entity ID from Hawk AI; Name ID format EMAIL, Name ID Basic Information, Primary email. Leave Signed response unticked: Google signs the assertion.",
            "Attribute mapping: Primary email as `email`. For groups, add Group membership and name the app attribute `groups`; Google sends only the groups you list there.",
            "Turn the app on for the people who need it (it can take a while to reach everyone), and run **Test sign-in**.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Google Workspace does not provision custom SAML apps with SCIM. Add people with **Add people on their first SAML sign-in**, or on [Settings → People](/settings/people), and use the groups attribute for the mappings. A person removed in Google can no longer sign in, but stays in Hawk AI until removed there.",
        },
      ],
    },
    {
      id: "jumpcloud",
      title: "JumpCloud",
      who: "JumpCloud administrators",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the JumpCloud Admin Portal, open SSO Applications, Add New Application, **Custom Application**, and choose to manage single sign-on with SAML and identity management (SCIM).",
            "SSO tab: IdP Entity ID of your choosing; SP Entity ID is the Entity id; ACS URL is the ACS URL; SAMLSubject NameID is email, format emailAddress; signature algorithm RSA-SHA256, and sign the assertion.",
            "Attributes: add `email` (email) and `name` (displayname or fullname), and turn on **Include group attribute** named `groups`.",
            "Save, export the metadata and import its XML in Hawk AI. Bind the user groups to the application, and run **Test sign-in**.",
            "Identity Management tab: SCIM 2.0, Base URL from Hawk AI, Token Key the token, and the user name as the work email. Test, then activate. Groups bound to the application are pushed as SCIM groups.",
          ],
        },
      ],
    },
    {
      id: "problems",
      title: "When sign-in is refused",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "The person sees a sentence on the sign-in page; the reason, in more detail, is in the audit log as a refused single sign-on. **Test sign-in** shows the same reason on the settings page.",
        },
        {
          kind: "table",
          head: ["Reason", "What to do"],
          rows: [
            ["The signature does not match the certificate", "The identity provider changed its certificate: import its metadata again."],
            ["Made for another service provider (Audience), or sent to another address (Recipient, Destination)", "The Entity id or ACS URL in the identity provider differs from the ones on the settings page: copy them again. They change if the console's address changes."],
            ["Expired, or not valid yet", "The clock of the Hawk AI server or of the identity provider is wrong by more than two minutes: set both by NTP."],
            ["Started at the identity provider", "Sign in from Hawk AI's sign-in page, or allow sign-in started at the identity provider."],
            ["Already used", "The browser sent the same answer twice (back button, refresh): sign in again."],
            ["Not signed", "Set the identity provider to sign the assertion (or the response, as chosen on the settings page)."],
            ["Has no access here", "The person is not in the workspace: add them, provision them with SCIM, or turn on adding people on their first sign-in."],
            ["Also works in another workspace", "Someone in several workspaces signs in with SAML only when every one of them trusts the same identity provider; otherwise they use the other workspace's sign-in."],
          ],
        },
      ],
    },
  ],
};
