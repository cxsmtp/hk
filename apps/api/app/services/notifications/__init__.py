"""Alerts, SIEM streaming and scheduled report emails (HK-00.03.42), under Settings → Alerts & reports.

- :mod:`.events`: which audit log entries are alerts (blocked prompts, high-risk detections, connector failures, an
  update that failed or was rolled back, a failed backup, the licence running out, ...), with their severity and a
  redacted summary: never a prompt, never a detected value.
- :mod:`.outbound`: where the server may send them (the outbound destination policy, as for connectors) and how the
  addresses and secrets are kept (encrypted with the connector secrets key).
- :mod:`.alerts`: Slack, Microsoft Teams and signed HTTPS webhooks: the messages, the queue, retries with backoff,
  repeats grouped and a cap per destination, failures kept for the console.
- :mod:`.siem_stream`: the audit log streamed to syslog over TLS (RFC 5425, CEF or JSON), Splunk HEC and Microsoft
  Sentinel (Logs Ingestion API) from a cursor that moves only once the SIEM took the events.
- :mod:`.report_emails`: the existing reports (value / POV report, compliance packs, licence usage) emailed on a
  schedule through the server's email settings (app/services/mailer.py).

The worker runs it all every minute (app/jobs/notification_jobs.py).
"""
