#!/usr/bin/env python3
"""Make or inspect a Hawk AI licence file (.hawkai), v3 (apps/api/app/services/activation_service.py).

For the owner of Hawk AI. The private key is read from the PEM file given with --key for this one run and is never
written anywhere; the licence is checked with the public key built into Hawk AI (ISSUER_KEYS below, the same as the
server's) before the file is written, so a licence made with any other key is never produced.

Make a licence from a customer's licence request:

    python3 tools/hawk_licence.py --key ~/keys/hawk-owner.pem --request hawk-ai-HK-ABCD-....hawkai-request \\
        --users 250 --expires 2027-12-31 --modules discover,browser,govern

or with the installation ID and organisation given directly:

    python3 tools/hawk_licence.py --key ~/keys/hawk-owner.pem --installation-id HK-ABCD-EFGH-JKLM-NPQR \\
        --org "Acme Corp" --users 250 --expires 2027-12-31 --modules all [--tenants 3] [--out acme.hawkai]

A proof-of-value (POV) licence: ``--type pov``, with the POV's first day (default: today, UTC); the POV ends when the
licence expires. Hawk AI then builds the POV report for that window, and keeps it available after the licence ends:

    python3 tools/hawk_licence.py --key ~/keys/hawk-owner.pem --request hawk-ai-HK-ABCD-....hawkai-request \\
        --type pov --pov-start 2027-01-04 --expires 2027-02-03 --users 50 --modules all

Inspect a licence file (no key needed):

    python3 tools/hawk_licence.py --inspect acme.hawkai

The licence works through the --expires day (UTC). --users is the number of licensed users: distinct people seen
using AI through Hawk AI in a rolling 30 days. Needs Python 3.9+ and the ``cryptography`` package.
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key, load_pem_private_key

#: The owner's public key(s), base64 SPKI DER: the same as ISSUER_KEYS in apps/api/app/services/activation_service.py.
ISSUER_KEYS: list[str] = [
    "MCowBQYDK2VwAyEAlWEwF9lhzKv0IZ1GaDJSmlJqaZd7Gc1JqvYju52uKo4=",
]

PREFIX = "HK3"
VERSION = 3
FILE_FORMAT = "hawkai-licence"
REQUEST_FORMAT = "hawkai-licence-request"
FILE_EXTENSION = ".hawkai"
MODULES = ("discover", "browser", "govern", "gateway", "redteam", "deceive")
MAX_FILE_BYTES = 16 * 1024
#: The kinds of licence (signed as "licenceType"): a proof of value, or production. A licence without it is production.
LICENCE_TYPES = ("pov", "production")


class LicenceError(Exception):
    """A plain sentence for the person running the tool."""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def iso(moment: datetime) -> str:
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def public_key_text(private_key: Ed25519PrivateKey) -> str:
    return base64.b64encode(private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()


def load_private_key(path: str) -> Ed25519PrivateKey:
    try:
        data = Path(path).expanduser().read_bytes()
    except OSError as error:
        raise LicenceError(f"Cannot read the key file {path}: {error.strerror or error}.") from None
    try:
        key = load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as error:
        raise LicenceError(f"{path} is not an unencrypted PEM private key ({error}).") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise LicenceError(f"{path} is not an Ed25519 private key.")
    return key


def parse_modules(text: str) -> dict[str, bool]:
    value = str(text or "").strip().lower()
    if value == "all":
        return {module: True for module in MODULES}
    if value == "none":
        return {module: False for module in MODULES}
    chosen = [part.strip() for part in value.split(",") if part.strip()]
    unknown = [part for part in chosen if part not in MODULES]
    if unknown or not chosen:
        raise LicenceError(f"Unknown module(s): {', '.join(unknown) or '(none)'}. Choose 'all' or some of: {', '.join(MODULES)}.")
    return {module: module in chosen for module in MODULES}


def parse_expiry(text: str, today: date) -> datetime:
    """The licence works through this day (UTC): it ends at the start of the next one."""
    try:
        day = date.fromisoformat(str(text).strip())
    except ValueError:
        raise LicenceError(f"--expires must be a date as YYYY-MM-DD, not {text!r}.") from None
    if day < today:
        raise LicenceError(f"--expires {day.isoformat()} is in the past.")
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc) + timedelta(days=1)


def normalize_installation_id(value: Any) -> str:
    return str(value or "").strip().upper()


def read_request(path: str) -> dict[str, Any]:
    try:
        body = json.loads(Path(path).expanduser().read_text(encoding="utf-8-sig"))
    except OSError as error:
        raise LicenceError(f"Cannot read the licence request {path}: {error.strerror or error}.") from None
    except ValueError:
        raise LicenceError(f"{path} is not a Hawk AI licence request.") from None
    if not isinstance(body, dict) or body.get("format") != REQUEST_FORMAT or not body.get("installationId"):
        raise LicenceError(f"{path} is not a Hawk AI licence request.")
    return body


def make_payload(
    *,
    installation_id: str,
    org: str,
    users: int,
    expires: datetime,
    modules: dict[str, bool],
    issued: datetime,
    licence_id: str | None = None,
    tenants: int | None = None,
    licence_type: str = "production",
    pov_start: date | None = None,
) -> dict[str, Any]:
    installation_id = normalize_installation_id(installation_id)
    org = str(org or "").strip()
    if not installation_id:
        raise LicenceError("An installation ID is needed (--installation-id or --request).")
    if not org:
        raise LicenceError("An organisation is needed (--org, or a licence request that names one).")
    if not isinstance(users, int) or isinstance(users, bool) or users < 1:
        raise LicenceError("--users must be a whole number of at least 1.")
    payload: dict[str, Any] = {
        "v": VERSION,
        "id": licence_id or f"lic-{issued.strftime('%Y%m%d')}-{secrets.token_hex(4)}",
        "org": org,
        "installationId": installation_id,
        "scopes": ["product"],
        "maxUsers": users,
        "modules": {module: bool(modules.get(module, False)) for module in MODULES},
        "issued": iso(issued),
        "expires": iso(expires),
    }
    licence_type = str(licence_type or "production").strip().lower()
    if licence_type not in LICENCE_TYPES:
        raise LicenceError(f"--type must be one of: {', '.join(LICENCE_TYPES)}.")
    payload["licenceType"] = licence_type
    if licence_type == "pov":
        start = pov_start or issued.date()
        start_at = datetime(start.year, start.month, start.day, tzinfo=timezone.utc)
        if start_at >= expires:
            raise LicenceError("--pov-start must be before the licence's last day (--expires).")
        payload["povStart"] = iso(start_at)
    elif pov_start is not None:
        raise LicenceError("--pov-start is only for a POV licence (--type pov).")
    if tenants is not None:
        if tenants < 1:
            raise LicenceError("--tenants must be at least 1.")
        payload["scopes"] = ["product", "tenants"]
        payload["maxTenants"] = tenants
    return payload


def sign(private_key: Ed25519PrivateKey, payload: dict[str, Any]) -> str:
    head = f"{PREFIX}.{b64url(json.dumps(payload, separators=(',', ':'), sort_keys=True).encode('utf-8'))}"
    return f"{head}.{b64url(private_key.sign(head.encode('utf-8')))}"


def _signed_by(key: str, signed: bytes, signature: bytes) -> bool:
    try:
        public_key = load_der_public_key(base64.b64decode(key))
        if not isinstance(public_key, Ed25519PublicKey):
            return False
        public_key.verify(signature, signed)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def verify(licence: str, keys: list[str] | None = None) -> dict[str, Any]:
    """The payload of a licence signed by one of the issuer keys; LicenceError otherwise."""
    parts = str(licence or "").strip().split(".")
    if len(parts) != 3 or parts[0] not in ("HK2", "HK3"):
        raise LicenceError("This is not a Hawk AI licence.")
    try:
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        signature = b64url_decode(parts[2])
    except (ValueError, UnicodeDecodeError):
        raise LicenceError("This is not a Hawk AI licence.") from None
    keys = ISSUER_KEYS if keys is None else keys
    if not any(_signed_by(key, f"{parts[0]}.{parts[1]}".encode("utf-8"), signature) for key in keys):
        raise LicenceError("This licence was not signed with the owner's key built into Hawk AI, or it was changed.")
    if not isinstance(payload, dict) or payload.get("v") != {"HK2": 2, "HK3": 3}[parts[0]]:
        raise LicenceError("This licence's version does not match its prefix.")
    return payload


def licence_file(licence: str, payload: dict[str, Any]) -> bytes:
    body = {
        "format": FILE_FORMAT,
        "v": VERSION,
        "licence": licence,
        # For people to read; Hawk AI reads only the signed licence above.
        "org": payload["org"],
        "installationId": payload["installationId"],
        "maxUsers": payload["maxUsers"],
        "modules": [m for m in MODULES if payload["modules"].get(m)],
        "expires": payload["expires"],
    }
    if payload.get("licenceType"):
        body["licenceType"] = payload["licenceType"]
    if payload.get("povStart"):
        body["povStart"] = payload["povStart"]
    data = (json.dumps(body, indent=2) + "\n").encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise LicenceError("The licence file would be too large for Hawk AI to take.")
    return data


def read_licence_file(path: str) -> str:
    try:
        data = Path(path).expanduser().read_bytes()
    except OSError as error:
        raise LicenceError(f"Cannot read {path}: {error.strerror or error}.") from None
    try:
        body = json.loads(data.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError):
        raise LicenceError(f"{path} is not a Hawk AI licence file.") from None
    if not isinstance(body, dict) or body.get("format") != FILE_FORMAT or not isinstance(body.get("licence"), str):
        raise LicenceError(f"{path} is not a Hawk AI licence file.")
    return body["licence"]


def licence_type_of(payload: dict[str, Any]) -> str:
    """'pov' or 'production': a licence without the field (all licences made before it) is production."""
    value = str(payload.get("licenceType") or "production").strip().lower()
    return value if value in LICENCE_TYPES else "production"


def licence_type_text(payload: dict[str, Any]) -> str:
    if licence_type_of(payload) != "pov":
        return "Production"
    start = str(payload.get("povStart") or "")[:10] or "?"
    try:
        expires = datetime.fromisoformat(str(payload.get("expires")).replace("Z", "+00:00"))
        last_day = (expires - timedelta(milliseconds=1)).date().isoformat()
    except ValueError:
        last_day = "?"
    return f"POV (proof of value), {start} to {last_day}"


def parse_pov_start(text: str | None) -> date | None:
    if text is None:
        return None
    try:
        return date.fromisoformat(str(text).strip())
    except ValueError:
        raise LicenceError(f"--pov-start must be a date as YYYY-MM-DD, not {text!r}.") from None


def describe(payload: dict[str, Any], *, now: datetime) -> list[str]:
    lines = [
        f"Version:          {payload.get('v')}",
        f"Licence ID:       {payload.get('id')}",
        f"Organisation:     {payload.get('org')}",
        f"Installation ID:  {payload.get('installationId')}",
        f"Type:             {licence_type_text(payload)}",
        f"Issued:           {payload.get('issued')}",
        f"Expires:          {payload.get('expires')}",
    ]
    try:
        expires = datetime.fromisoformat(str(payload.get("expires")).replace("Z", "+00:00"))
        last_day = (expires - timedelta(milliseconds=1)).date().isoformat()
        left = (expires - now).total_seconds() / 86400
        lines.append(f"Works through:    {last_day} (UTC)" + (" - EXPIRED" if left <= 0 else f", {int(left + 0.999)} days left"))
    except ValueError:
        lines.append("Works through:    (the expiry date cannot be read)")
    if payload.get("v") == 3:
        lines.append(f"Licensed users:   {payload.get('maxUsers')}")
        modules = payload.get("modules") if isinstance(payload.get("modules"), dict) else {}
        lines.append("Modules:          " + ", ".join(f"{m} {'on' if modules.get(m) else 'off'}" for m in MODULES))
    else:
        lines.append("Licensed users:   no cap (v2 licence; every module on)")
        if payload.get("maxUsers"):
            lines.append(f"Console users:    up to {payload.get('maxUsers')} active in each tenant")
    if "tenants" in (payload.get("scopes") or []):
        lines.append(f"Tenants:          up to {payload.get('maxTenants')}")
    return lines


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Make or inspect a Hawk AI .hawkai licence (v3).")
    parser.add_argument("--inspect", metavar="FILE", help="print the fields of a .hawkai licence file and check its signature")
    parser.add_argument("--key", metavar="PEM", help="the owner's Ed25519 private key (PEM); read for this run only, never stored")
    parser.add_argument("--request", metavar="FILE", help="the customer's .hawkai-request file (gives the installation ID and organisation)")
    parser.add_argument("--installation-id", help="the installation ID (HK-XXXX-XXXX-XXXX-XXXX), instead of --request")
    parser.add_argument("--org", help="the organisation the licence is for (default: the one in the request)")
    parser.add_argument("--users", type=int, help="the number of licensed users (people using AI through Hawk AI in 30 days)")
    parser.add_argument("--expires", metavar="YYYY-MM-DD", help="the last day the licence works (UTC)")
    parser.add_argument("--modules", default="all", help="'all', or a comma list of: " + ", ".join(MODULES))
    parser.add_argument("--tenants", type=int, help="allow several tenants: how many (optional)")
    parser.add_argument("--type", dest="licence_type", choices=LICENCE_TYPES, default="production", help="pov (proof of value) or production (the default)")
    parser.add_argument("--pov-start", metavar="YYYY-MM-DD", help="a POV licence's first day (default: today, UTC); the POV ends when the licence expires")
    parser.add_argument("--id", dest="licence_id", help="the licence ID (default: made up)")
    parser.add_argument("--out", metavar="FILE", help="where to write the .hawkai file (default: hawk-ai-<installation ID>.hawkai)")
    parser.add_argument("--force", action="store_true", help="overwrite --out if it exists")
    return parser


def run(argv: list[str] | None = None, *, now: datetime | None = None, out=sys.stdout) -> int:
    args = build_parser().parse_args(argv)
    now = now or datetime.now(timezone.utc)
    if args.inspect:
        payload = verify(read_licence_file(args.inspect))
        print(f"{args.inspect}: signed with the owner's key.", file=out)
        for line in describe(payload, now=now):
            print(line, file=out)
        return 0
    if not args.key:
        raise LicenceError("--key is required to make a licence (or use --inspect).")
    if args.users is None or not args.expires:
        raise LicenceError("--users and --expires are required.")
    request: dict[str, Any] = read_request(args.request) if args.request else {}
    installation_id = args.installation_id or request.get("installationId") or ""
    if args.installation_id and request and normalize_installation_id(args.installation_id) != normalize_installation_id(request.get("installationId")):
        raise LicenceError("--installation-id does not match the installation ID in the licence request.")
    payload = make_payload(
        installation_id=installation_id,
        org=args.org or request.get("organisation") or "",
        users=args.users,
        expires=parse_expiry(args.expires, now.date()),
        modules=parse_modules(args.modules),
        issued=now,
        licence_id=args.licence_id,
        tenants=args.tenants,
        licence_type=args.licence_type,
        pov_start=parse_pov_start(args.pov_start),
    )
    private_key = load_private_key(args.key)
    if public_key_text(private_key) not in ISSUER_KEYS:
        raise LicenceError("This private key is not the owner's: its public half is not the key built into Hawk AI.")
    licence = sign(private_key, payload)
    # Checked with the built-in public key before anything is written.
    if verify(licence) != payload:
        raise LicenceError("The licence did not verify after signing; nothing was written.")
    target = Path(args.out or f"hawk-ai-{payload['installationId']}{FILE_EXTENSION}").expanduser()
    if not target.name.lower().endswith(FILE_EXTENSION):
        raise LicenceError(f"--out must end in {FILE_EXTENSION}.")
    if target.exists() and not args.force:
        raise LicenceError(f"{target} already exists (use --force to overwrite it).")
    target.write_bytes(licence_file(licence, payload))
    print(f"Wrote {target}", file=out)
    for line in describe(payload, now=now):
        print(line, file=out)
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)
    except LicenceError as error:
        print(f"hawk_licence: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
