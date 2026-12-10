"""AWS connector reads, signed with AWS Signature Version 4 over Hawk AI's own outbound path (HK-00.03.31).

Before HK-00.03.31 the AWS connector needed boto3, which the Hawk AI image does not install, so every AWS pull ended
with "boto3 is not installed". The four reads here are plain HTTPS requests signed as AWS documents
(https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html), so they go through the
destination policy, the company proxy and the trusted certificates like every other connector:

- CloudTrail LookupEvents (cloudtrail:LookupEvents): management events of the last days, and those of Amazon Bedrock
  (EventSource bedrock.amazonaws.com): who invoked or changed which model, guardrail or agent.
- IAM ListRoles (iam:ListRoles).
- Amazon Bedrock GetModelInvocationLoggingConfiguration (bedrock:GetModelInvocationLoggingConfiguration) and
  ListGuardrails (bedrock:ListGuardrails).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit

import httpx

from app.services.outbound_destination_policy import OutboundDestinationPolicy, request_with_redirect_validation

SOURCE = "monitoring:aws"
CLOUDTRAIL_TARGET = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents"

#: What each read needs in the IAM policy of the Hawk AI user or role.
AWS_PERMISSIONS = {
    "cloudtrail_events": "cloudtrail:LookupEvents",
    "bedrock_events": "cloudtrail:LookupEvents",
    "iam_roles": "iam:ListRoles",
    "bedrock_logging": "bedrock:GetModelInvocationLoggingConfiguration",
    "bedrock_guardrails": "bedrock:ListGuardrails",
}


class AwsError(RuntimeError):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _sign(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def _canonical_query(query: str) -> str:
    pairs = sorted(parse_qsl(query, keep_blank_values=True))
    return "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in pairs)


def signed_headers(
    *,
    method: str,
    url: str,
    region: str,
    service: str,
    access_key: str,
    secret_key: str,
    session_token: str = "",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """The headers of a SigV4-signed request (Host is signed but left to the HTTP client to send)."""

    moment = now or datetime.now(timezone.utc)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    day = moment.strftime("%Y%m%d")
    parts = urlsplit(url)
    to_sign = {k.lower(): str(v).strip() for k, v in (headers or {}).items()}
    to_sign["host"] = parts.netloc
    to_sign["x-amz-date"] = amz_date
    if session_token:
        to_sign["x-amz-security-token"] = session_token
    names = sorted(to_sign)
    canonical_request = "\n".join(
        [
            method.upper(),
            quote(parts.path or "/", safe="/-_.~"),
            _canonical_query(parts.query),
            "".join(f"{name}:{to_sign[name]}\n" for name in names),
            ";".join(names),
            hashlib.sha256(body).hexdigest(),
        ]
    )
    scope = f"{day}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()])
    key = _sign(_sign(_sign(_sign(f"AWS4{secret_key}".encode(), day), region), service), "aws4_request")
    signature = hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()
    out = {k: v for k, v in to_sign.items() if k != "host"}
    out["authorization"] = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={';'.join(names)}, Signature={signature}"
    return out


MAX_XML_BYTES = 5_000_000


def _parse_xml(text: str) -> ET.Element:
    """Parse an AWS XML response safely: a document type or entity declaration (the way into entity-expansion and
    external-entity attacks) is refused outright, and so is an oversized body; AWS responses never carry either."""

    if len(text) > MAX_XML_BYTES:
        raise ET.ParseError("AWS response too large to parse")
    head = text.lower()
    if "<!doctype" in head or "<!entity" in head:
        raise ET.ParseError("AWS response carries a document type declaration")
    return ET.fromstring(text)  # nosec B314 - DTDs and entity declarations are refused above


def _explain(response: httpx.Response, *, permission: str) -> AwsError:
    code, message = "", ""
    try:
        body = response.json()
        code = str(body.get("__type") or body.get("code") or "").split("#")[-1]
        message = str(body.get("message") or body.get("Message") or "")
    except ValueError:
        try:
            root = _parse_xml(response.text)
            code = next((el.text or "" for el in root.iter() if el.tag.endswith("Code")), "")
            message = next((el.text or "" for el in root.iter() if el.tag.endswith("Message")), "")
        except ET.ParseError:
            pass
    said = f' (AWS said: "{message[:240]}")' if message else ""
    if code in {"UnrecognizedClientException", "InvalidClientTokenId", "InvalidSignatureException", "SignatureDoesNotMatch"}:
        return AwsError(f"AWS refused the access key ({code}): the access key ID or secret is wrong or deactivated.{said}", response.status_code)
    if code == "ExpiredTokenException" or code == "ExpiredToken":
        return AwsError(f"AWS refused the session token ({code}): it has expired; use a long-lived access key or a fresh session.{said}", response.status_code)
    if response.status_code == 403 or code in {"AccessDeniedException", "AccessDenied"}:
        return AwsError(f"AWS answered 403: the Hawk AI user or role lacks {permission}. Add it to its IAM policy.{said}", 403)
    return AwsError(f"AWS answered {response.status_code}{' ' + code if code else ''}.{said}", response.status_code)


class AwsClient:
    def __init__(self, *, access_key: str, secret_key: str, session_token: str, region: str, policy: OutboundDestinationPolicy) -> None:
        self.access_key, self.secret_key, self.session_token = access_key, secret_key, session_token
        self.region, self.policy = region, policy

    def call(self, method: str, url: str, *, service: str, region: str | None = None, body: bytes = b"", headers: dict[str, str] | None = None, permission: str) -> httpx.Response:
        signed = signed_headers(
            method=method,
            url=url,
            region=region or self.region,
            service=service,
            access_key=self.access_key,
            secret_key=self.secret_key,
            session_token=self.session_token,
            body=body,
            headers=headers,
        )
        response = request_with_redirect_validation(
            method,
            url,
            source=SOURCE,
            policy=self.policy,
            timeout=30.0,
            client_factory=httpx.Client,
            headers=signed,
            content=body if body else None,
        )
        if response.status_code >= 400:
            raise _explain(response, permission=permission)
        return response

    def lookup_events(self, *, days: int, event_source: str = "", max_records: int = 500) -> list[dict[str, Any]]:
        url = f"https://cloudtrail.{self.region}.amazonaws.com/"
        request: dict[str, Any] = {
            "MaxResults": 50,
            "StartTime": int((datetime.now(timezone.utc) - timedelta(days=days)).timestamp()),
        }
        if event_source:
            request["LookupAttributes"] = [{"AttributeKey": "EventSource", "AttributeValue": event_source}]
        events: list[dict[str, Any]] = []
        for _ in range(20):
            body = json.dumps(request).encode()
            response = self.call(
                "POST",
                url,
                service="cloudtrail",
                body=body,
                headers={"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": CLOUDTRAIL_TARGET},
                permission="cloudtrail:LookupEvents",
            )
            payload = response.json()
            for event in payload.get("Events") or []:
                events.append(_event_record(event))
            token = payload.get("NextToken")
            if not token or len(events) >= max_records:
                break
            request["NextToken"] = token
        return events[:max_records]

    def list_roles(self, *, max_records: int = 2000) -> list[dict[str, Any]]:
        roles: list[dict[str, Any]] = []
        marker = ""
        for _ in range(20):
            query = "Action=ListRoles&Version=2010-05-08&MaxItems=1000" + (f"&Marker={quote(marker, safe='')}" if marker else "")
            response = self.call("GET", f"https://iam.amazonaws.com/?{query}", service="iam", region="us-east-1", permission="iam:ListRoles")
            root = _parse_xml(response.text)
            for member in root.iter():
                if member.tag.endswith("member") and any(child.tag.endswith("RoleName") for child in member):
                    row = {child.tag.split("}")[-1]: (child.text or "") for child in member if len(child) == 0}
                    roles.append(
                        {
                            "id": row.get("RoleId") or row.get("Arn"),
                            "name": row.get("RoleName"),
                            "arn": row.get("Arn"),
                            "path": row.get("Path"),
                            "created": row.get("CreateDate"),
                            "description": row.get("Description", ""),
                        }
                    )
            truncated = next((el.text for el in root.iter() if el.tag.endswith("IsTruncated")), "false")
            marker = next((el.text or "" for el in root.iter() if el.tag.endswith("Marker")), "")
            if truncated != "true" or not marker or len(roles) >= max_records:
                break
        return roles[:max_records]

    def bedrock_logging(self) -> dict[str, Any]:
        response = self.call(
            "GET",
            f"https://bedrock.{self.region}.amazonaws.com/logging/modelinvocations",
            service="bedrock",
            permission="bedrock:GetModelInvocationLoggingConfiguration",
        )
        config = (response.json() or {}).get("loggingConfig") or {}
        destinations = [name for name in ("s3Config", "cloudWatchConfig") if config.get(name)]
        return {
            "id": f"bedrock-logging-{self.region}",
            "title": f"Bedrock model invocation logging in {self.region}: {'on (' + ', '.join(destinations) + ')' if destinations else 'off'}",
            "status": "on" if destinations else "off",
            "region": self.region,
            "textDataDeliveryEnabled": config.get("textDataDeliveryEnabled"),
            "imageDataDeliveryEnabled": config.get("imageDataDeliveryEnabled"),
            "embeddingDataDeliveryEnabled": config.get("embeddingDataDeliveryEnabled"),
        }

    def list_guardrails(self, *, max_records: int = 500) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        token = ""
        for _ in range(10):
            url = f"https://bedrock.{self.region}.amazonaws.com/guardrails?maxResults=100" + (f"&nextToken={quote(token, safe='')}" if token else "")
            payload = self.call("GET", url, service="bedrock", permission="bedrock:ListGuardrails").json() or {}
            for row in payload.get("guardrails") or []:
                rows.append({"id": row.get("arn") or row.get("id"), "name": row.get("name"), "status": row.get("status"), "version": row.get("version"), "updatedAt": row.get("updatedAt"), "createdAt": row.get("createdAt")})
            token = str(payload.get("nextToken") or "")
            if not token or len(rows) >= max_records:
                break
        return rows[:max_records]


def _event_record(event: dict[str, Any]) -> dict[str, Any]:
    detail: dict[str, Any] = {}
    try:
        detail = json.loads(event.get("CloudTrailEvent") or "{}")
    except ValueError:
        detail = {}
    identity = detail.get("userIdentity") if isinstance(detail.get("userIdentity"), dict) else {}
    when = event.get("EventTime")
    if isinstance(when, (int, float)):
        when = datetime.fromtimestamp(when, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    request = detail.get("requestParameters") if isinstance(detail.get("requestParameters"), dict) else {}
    return {
        "id": event.get("EventId"),
        "eventName": event.get("EventName"),
        "title": f"{event.get('EventName')} by {event.get('Username') or identity.get('arn') or 'unknown'}",
        "eventSource": event.get("EventSource"),
        "username": event.get("Username"),
        "time": when,
        "sourceIPAddress": detail.get("sourceIPAddress"),
        "awsRegion": detail.get("awsRegion"),
        "userAgent": detail.get("userAgent"),
        "errorCode": detail.get("errorCode"),
        "principalArn": identity.get("arn"),
        "modelId": request.get("modelId") if isinstance(request.get("modelId"), str) else None,
        "readOnly": event.get("ReadOnly"),
    }
