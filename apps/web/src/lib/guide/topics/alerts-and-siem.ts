import type { GuideTopic } from "../types";

/**
 * app/services/notifications (alerts.py, siem_stream.py, report_emails.py, outbound.py), Settings → Alert destinations,
 * SIEM streaming and Scheduled reports.
 */
export const alertsAndSiem: GuideTopic = {
  slug: "alerts-and-siem",
  title: "Alerts, SIEM and report emails",
  summary: "Sending alerts to Slack, Microsoft Teams or your own webhook; streaming the audit log to Splunk, Microsoft Sentinel or a syslog collector over TLS; and emailing reports on a schedule, step by step.",
  sections: [
    {
      id: "what-is-sent",
      title: "What is sent, and what never is",
      blocks: [
        {
          kind: "p",
          text: "Alerts and SIEM events are made from the audit log. An alert says what happened (a prompt blocked, a connector failing, a backup that failed), how severe it is, where and when, with a redacted preview only. The prompt itself, the file and the sensitive values found are never sent: a detection is described by the kinds of data found and how many (\"2 × credit card number\"), and every text is checked once more for anything that still reads as an email address, a phone or card number or a secret before it leaves.",
        },
        {
          kind: "table",
          head: ["Event", "Default severity", "When"],
          rows: [
            ["Prompt or upload blocked", "High", "The gateway, browser extension or desktop agent blocked a prompt, upload or AI action."],
            ["High-risk detection", "High", "Sensitive data or a high-risk signal was found (masked, warned or recorded), or an AI system's risk was raised."],
            ["Unsanctioned AI app blocked", "Medium", "An AI application was blocked by hand or automatically."],
            ["Connector failure", "Medium", "A connector pull or test failed, or enforcement could not be routed."],
            ["Licence expiring or expired", "High", "Checked once a day: the licence ends within 30 days, or Hawk AI has stopped."],
            ["Update failed or rolled back", "High", "An update did not install, or the self-check rolled it back."],
            ["Backup failed", "High", "A scheduled or manual backup failed."],
            ["Self-check problem", "Medium", "A support case was raised, a certificate renewal failed, or the integrity check found a change."],
            ["Fail-secure mode", "Critical", "Governance refuses AI requests until it recovers."],
          ],
        },
        {
          kind: "p",
          text: "The licence, update, backup and self-check events concern the whole server: they go to the destinations of the server's own workspace (the first one created). Each destination chooses its events and a minimum severity.",
        },
      ],
    },
    {
      id: "slack",
      title: "Slack",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "In Slack, open api.slack.com/apps → **Create New App** → **From scratch**, name it (Hawk AI alerts) and pick your workspace.",
            "Under **Incoming Webhooks**, turn **Activate Incoming Webhooks** on, then **Add New Webhook to Workspace** and choose the channel (#security-alerts). Copy the address: it starts with `https://hooks.slack.com/services/`.",
            "In Hawk AI open [Settings → Alert destinations](/settings/alerts), choose **Slack**, give it a name, paste the address, tick the events and pick the minimum severity. **Add**.",
            "Press **Send test**: a message titled \"Test alert from Hawk AI\" appears in the channel.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "The address is the secret: whoever has it can post to the channel. Hawk AI keeps it encrypted and shows only its start. To change channel, make a new webhook in Slack and paste it under **Edit**.",
        },
      ],
    },
    {
      id: "teams",
      title: "Microsoft Teams",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "In Teams, open the channel, choose **…** → **Workflows**, and pick the template **Post to a channel when a webhook request is received**.",
            "Name the workflow, check the team and channel, and **Add workflow**. Copy the address it shows (on a `logic.azure.com` or `environment.api.powerplatform.com` host).",
            "In Hawk AI open [Settings → Alert destinations](/settings/alerts), choose **Microsoft Teams**, paste the address, tick the events and **Add**.",
            "Press **Send test**: an Adaptive Card appears in the channel, coloured by severity, with a link back to the console.",
          ],
        },
        {
          kind: "p",
          text: "The older Office 365 connector addresses (`webhook.office.com`) are still accepted while Microsoft keeps them working; use a workflow for anything new.",
        },
      ],
    },
    {
      id: "webhook",
      title: "Your own webhook (signed)",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "A generic destination for a SOAR, ticketing system or your own service. Hawk AI sends a JSON body by HTTPS with these headers: `X-Hawk-Timestamp` (seconds since 1970), `X-Hawk-Signature`, `X-Hawk-Event` (the event, such as `prompt.blocked`) and `X-Hawk-Delivery` (the delivery's id, the same on every retry: use it to drop repeats).",
        },
        {
          kind: "steps",
          items: [
            "In [Settings → Alert destinations](/settings/alerts) choose **Webhook (HTTPS, signed)**, give your address and **Add**.",
            "Copy the signing secret shown once. **New secret** makes another (the old one stops at once).",
            "In your receiver, check every request: compute HMAC-SHA256 with the secret over the timestamp, a full stop, then the raw body exactly as received; the signature header is `v1=` followed by that digest in hexadecimal. Compare in constant time, and refuse a timestamp more than 5 minutes from your clock.",
            "Answer 2xx within 10 seconds. Any other answer, or none, is retried.",
          ],
        },
        {
          kind: "code",
          caption: "Checking a request (Python)",
          lines: [
            "import hashlib, hmac, time",
            "def valid(secret: str, headers, body: bytes) -> bool:",
            "    ts = headers[\"X-Hawk-Timestamp\"]",
            "    if abs(time.time() - int(ts)) > 300:",
            "        return False",
            "    digest = hmac.new(secret.encode(), ts.encode() + b\".\" + body, hashlib.sha256).hexdigest()",
            "    return hmac.compare_digest(\"v1=\" + digest, headers[\"X-Hawk-Signature\"])",
          ],
        },
      ],
    },
    {
      id: "delivery",
      title: "Retries, grouping and failed deliveries",
      blocks: [
        {
          kind: "list",
          items: [
            "Alerts are sent by the worker within about a minute. A failed send is tried again after 30 seconds, 2 minutes, 10 minutes, 30 minutes, 2 hours and 6 hours. After the seventh attempt the delivery is marked failed and listed under **Failed deliveries**, with the answer received; **Retry** sends it again. An address that answers 400, 401, 403, 404 or 410 is not retried: it needs fixing.",
            "Repeats of the same alert (same event, same place) within 10 minutes are grouped: one message, then one more at the end of the window with the count (\"×14\").",
            "Each destination gets at most 20 messages a minute; the rest wait their turn, they are not dropped.",
            "Every change, test and retry is in the audit log (Settings → Audit log), never with the address or secret.",
          ],
        },
      ],
    },
    {
      id: "siem",
      title: "SIEM streaming: how it works",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "A stream sends the workspace's audit log, in order, from a cursor: the sequence number of the last event the SIEM accepted. Every minute the worker sends what came after it, up to 200 events a request, and moves the cursor only when the SIEM has accepted them. If a request fails, the cursor stays and the stream tries again with growing waits (30 seconds up to an hour), so nothing is skipped. Delivery is at least once: after a failure an event can arrive twice. Each one carries its event id and sequence number; use them to drop repeats.",
        },
        {
          kind: "list",
          items: [
            "**Backlog** on [Settings → SIEM streaming](/settings/siem) is how many events the SIEM has not accepted yet; **Send test event** sends one event named `hawk.siem.test` without moving the cursor.",
            "A new stream starts from now; choose **The whole audit log** to send the history first.",
            "Events are the same redacted projection as the SIEM export: people appear as a keyed pseudonym (set `SIEM_PSEUDONYMIZATION_KEY`, 32 characters or more, to keep the same pseudonyms across servers), never as their email address.",
          ],
        },
      ],
    },
    {
      id: "splunk-hec",
      title: "Splunk HTTP Event Collector",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "In Splunk: **Settings → Data inputs → HTTP Event Collector → Global Settings**: **All Tokens** enabled, **Enable SSL** on (port 8088 by default). On Splunk Cloud the collector is already on.",
            "**New Token**: name it Hawk AI; leave **Enable indexer acknowledgement** off. Source type: **Select** and type `hawk:audit` (or your own). Choose the index (create `hawk` if you want one of its own). Copy the token.",
            "In Hawk AI open [Settings → SIEM streaming](/settings/siem), choose **Splunk HEC**, and give the address: `https://<your-host>:8088` on premises, or `https://http-inputs-<stack>.splunkcloud.com` on Splunk Cloud (Hawk AI adds the `/services/collector/event` path). Paste the token, the index if not the token's default, and the source type. **Add**.",
            "**Send test event**, then search in Splunk for the source type with the event name `hawk.siem.test`.",
          ],
        },
        {
          kind: "p",
          text: "Each event goes in HEC's JSON form with its time, `host`, source `hawk-ai`, the source type and the index. The collector's certificate must be one your server trusts: for a private CA, add it under [Settings → Network & proxy](/settings/network).",
        },
      ],
    },
    {
      id: "sentinel",
      title: "Microsoft Sentinel (Logs Ingestion API)",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the Azure portal, **Microsoft Entra ID → App registrations → New registration**: name it Hawk AI Sentinel. Note the **Directory (tenant) ID** and **Application (client) ID**; under **Certificates & secrets** make a client secret and copy its value.",
            "**Monitor → Data collection endpoints → Create** in the region of your Log Analytics workspace. Copy its **Logs ingestion** address (it ends in `ingest.monitor.azure.com`).",
            "In the Log Analytics workspace behind Sentinel: **Tables → Create → New custom log (DCR-based)**. Name the table `HawkAI` (it becomes `HawkAI_CL`), choose the endpoint, and create a new data collection rule. When asked for a sample, upload a file with one event (send a test event once to a webhook or Splunk, or use the column list below); keep the transformation as `source`.",
            "Open the data collection rule: copy its **Immutable ID** (`dcr-` and 32 characters) from **JSON View**; the stream is `Custom-HawkAI_CL`. Under **Access control (IAM)**, give the app registration the role **Monitoring Metrics Publisher** on that rule.",
            "In Hawk AI open [Settings → SIEM streaming](/settings/siem), choose **Microsoft Sentinel** and enter the directory ID, client ID, client secret, the endpoint address, the immutable ID and the stream name. **Add**, then **Send test event**. Role assignments can take up to 30 minutes to work: a 403 at first is normal.",
          ],
        },
        {
          kind: "p",
          text: "Columns sent: TimeGenerated, EventId, EventType, Severity, SeverityId, Decision, Enforcement, ControlMode, Status, SourceSurface, ActorId, AiSystemId, CorrelationId, RecommendedAction, ResourceUrl, TenantId, OcsfCategoryUid, OcsfClassUid, OcsfTypeUid, Vendor, Sequence and AlertType. Columns your table does not have are dropped by the rule, so add the ones you want to query.",
        },
        {
          kind: "note",
          tone: "info",
          text: "The older HTTP Data Collector API (workspace ID and shared key) is retired by Microsoft and is not offered.",
        },
      ],
    },
    {
      id: "syslog-tls",
      title: "Syslog over TLS (CEF or JSON)",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "For QRadar, ArcSight, Elastic, a syslog-ng or rsyslog relay and other collectors. Hawk AI opens a TLS connection (TLS 1.2 or later) and sends RFC 5424 messages with RFC 5425 octet-counted framing, as CEF (one line per event, vendor Hawk, product Hawk AI) or JSON. The port is usually 6514.",
        },
        {
          kind: "steps",
          items: [
            "On the collector, turn on a TLS syslog input with octet-counted framing on port 6514 (rsyslog: the imtcp module with a TLS stream driver; syslog-ng: a network() source with transport(\"tls\")).",
            "In Hawk AI open [Settings → SIEM streaming](/settings/siem), choose **Syslog over TLS**, give the collector's host name and port, and the format.",
            "Pin the collector's certificate: paste the CA certificate that signed it (PEM), so only that CA is trusted for this stream, and, to pin the certificate itself, its SHA-256 fingerprint.",
            "If the collector wants a client certificate (mutual TLS), paste the client certificate and its private key (PEM, not protected by a passphrase). The key is kept encrypted and never shown again.",
            "**Add**, then **Send test event**.",
          ],
        },
        {
          kind: "code",
          caption: "The collector certificate's SHA-256 fingerprint",
          lines: ["openssl s_client -connect siem.example.com:6514 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256"],
        },
      ],
    },
    {
      id: "company-network",
      title: "A collector or webhook on the company network",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "As for connectors, alerts and SIEM events go only to addresses on the internet unless the server's administrator lists the address. A Splunk server, syslog collector or webhook at a private address (10.x, 172.16–31.x, 192.168.x) needs its origin in `OUTBOUND_DESTINATION_ALLOWLIST`, under `alerts` (Slack, Teams, webhooks) or `siem` (Splunk HEC, Sentinel, syslog), in `deploy/.env`, then `sudo deploy/install.sh`:",
        },
        {
          kind: "code",
          lines: ["OUTBOUND_DESTINATION_ALLOWLIST={\"siem\": [\"https://splunk.corp.example:8088\", \"https://syslog.corp.example:6514\"], \"alerts\": [\"https://soar.corp.example\"]}"],
        },
        {
          kind: "p",
          text: "A syslog collector is listed as `https://host:port` too. Loopback, link-local and cloud metadata addresses are never reached, listed or not. Slack, Teams, Splunk Cloud and Sentinel's own hosts are allowed already.",
        },
      ],
    },
    {
      id: "report-emails",
      title: "Report emails (SMTP and schedules)",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "Set up the email server once in [Settings → Email (SMTP)](/settings/email) and pass its test (see [Email (SMTP)](/settings/guide/email#set-up)). No report is sent until it has.",
            "Open [Settings → Scheduled reports](/settings/report-emails) and choose the report: the value report, the compliance packs summary or (for the server's own administrators) the licence usage summary. You can schedule only a report your role can read.",
            "Choose PDF (attached) or HTML (in the email), daily, weekly (a day) or monthly (a day from 1 to 28), and the hour in UTC.",
            "Add up to 20 recipients, separated by commas or new lines. Each address is checked; repeats are removed.",
            "**Schedule**, then **Send now** to check it arrives. The last result (sent, partial, failed) is shown; a failed send is tried again 30 minutes later.",
          ],
        },
        {
          kind: "note",
          tone: "warn",
          text: "Reports contain your figures, not prompts. Send them only to people who may read them: an address outside the company sees them too.",
        },
      ],
    },
  ],
};
