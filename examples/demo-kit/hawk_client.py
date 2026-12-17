"""A tiny client for Hawk AI's API, used by every script in the demo kit (Python 3.9+, standard library only).

Nothing here stores a password, an access token or a provider key. The demo state file (app keys and the ids the
setup made) is written with 0600 permissions and read back by the other scripts.

The transport is replaceable (``HawkClient(transport=...)``) so the kit's tests can send the very same requests to
the API's test client instead of the network.
"""

from __future__ import annotations

import getpass
import json
import os
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_API_URL = "http://localhost:3080/api"
DEFAULT_STATE_FILE = os.path.join("~", ".hawk-demo", "demo-state.json")

ASSISTANT_NAME = "Acme Bank Assistant"
AGENT_NAME = "Acme Agent"

#: (method, url, headers, body bytes or None) -> (status, body bytes)
Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], Tuple[int, bytes]]


class HawkError(RuntimeError):
    """An API call that did not succeed: the HTTP status and the API's answer (never a secret we sent)."""

    def __init__(self, method: str, path: str, status: int, body: Any) -> None:
        self.method = method
        self.path = path
        self.status = status
        self.body = body
        super().__init__(f"{method} {path} -> HTTP {status}: {short(body)}")

    @property
    def code(self) -> str:
        """The API's error code when it gave one (detail.code or error.code)."""

        body = self.body if isinstance(self.body, dict) else {}
        for holder in (body.get("detail"), body.get("error"), (body.get("detail") or {}).get("error") if isinstance(body.get("detail"), dict) else None):
            if isinstance(holder, dict) and holder.get("code"):
                return str(holder["code"])
        return ""


def short(value: Any, limit: int = 300) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= limit else text[: limit - 1] + "..."


def is_https_localhost(url: str) -> bool:
    """https:// to this machine (by host name, not by prefix: https://localhost.example.com is another machine)."""

    try:
        parts = urllib.parse.urlsplit(url)
        return parts.scheme.lower() == "https" and (parts.hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}
    except ValueError:
        return False


def urllib_transport(*, ca_file: Optional[str] = None, insecure: bool = False, timeout: float = 180.0) -> Transport:
    """The real network. ``insecure`` skips certificate checks (only for https://localhost with Hawk AI's self-signed
    certificate; prefer ``ca_file``)."""

    context: Optional[ssl.SSLContext] = None
    if ca_file:
        context = ssl.create_default_context(cafile=ca_file)
    elif insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    def send(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Tuple[int, bytes]:
        if insecure and not ca_file and not is_https_localhost(url):
            raise ValueError("insecure (no certificate check) is only for https://localhost; use ca_file for other hosts")
        request = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=context) as response:  # noqa: S310 - http(s) only
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    return send


class HawkClient:
    """Calls Hawk AI's API at ``base_url`` (e.g. http://localhost:3080/api) as a signed-in person or an app key."""

    def __init__(self, base_url: str = DEFAULT_API_URL, *, transport: Optional[Transport] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.transport = transport or urllib_transport()
        self.access_token: Optional[str] = None
        self.tenant_id: Optional[str] = None
        self.user_id: Optional[str] = None

    # -- plumbing ------------------------------------------------------------------------------------------------

    def headers(self, *, app_key: Optional[str] = None) -> Dict[str, str]:
        out = {"Accept": "application/json", "User-Agent": "hawk-demo-kit/1"}
        if app_key:
            out["Authorization"] = f"Bearer {app_key}"
        elif self.access_token:
            out["Authorization"] = f"Bearer {self.access_token}"
            if self.tenant_id:
                out["X-Tenant-ID"] = self.tenant_id
        return out

    def call(self, method: str, path: str, body: Any = None, *, app_key: Optional[str] = None, ok: Tuple[int, ...] = (200, 201)) -> Any:
        headers = self.headers(app_key=app_key)
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        status, raw = self.transport(method, f"{self.base_url}{path}", headers, data)
        try:
            parsed: Any = json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            parsed = raw.decode("utf-8", errors="replace")
        if status not in ok:
            raise HawkError(method, path, status, parsed)
        return parsed

    def get(self, path: str, **kwargs: Any) -> Any:
        return self.call("GET", path, **kwargs)

    def post(self, path: str, body: Any = None, **kwargs: Any) -> Any:
        return self.call("POST", path, body if body is not None else {}, **kwargs)

    def put(self, path: str, body: Any, **kwargs: Any) -> Any:
        return self.call("PUT", path, body, **kwargs)

    def patch(self, path: str, body: Any, **kwargs: Any) -> Any:
        return self.call("PATCH", path, body, **kwargs)

    # -- sign-in -------------------------------------------------------------------------------------------------

    def login(self, email: str, password: str, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """POST /auth/login: keeps the access token in memory only, and the first tenant (or ``tenant_id``)."""

        body = self.call("POST", "/auth/login", {"email": email, "password": password})
        if not isinstance(body, dict) or "access_token" not in body:
            if isinstance(body, dict) and (body.get("ticket") or body.get("two_step") or body.get("method")):
                raise SystemExit(
                    "This account uses two-step sign-in, which the demo scripts cannot answer. Use a demo account without "
                    "two-step sign-in (Settings > People), or sign in once in the console and pass its token with HAWK_ACCESS_TOKEN."
                )
            raise SystemExit(f"Sign-in did not return a token: {short(body)}")
        if body.get("must_change_password"):
            raise SystemExit("This account still has its first, temporary password. Sign in once in the console (https://localhost:8333), choose a new password, then run this again.")
        self.access_token = str(body["access_token"])
        tenants = list(body.get("tenants") or [])
        chosen = tenant_id or str(body.get("selected_tenant_id") or "") or (str(tenants[0]["id"]) if tenants else "")
        if not chosen:
            raise SystemExit("This account is not a member of any organisation in Hawk AI.")
        self.tenant_id = chosen
        self.user_id = str((body.get("user") or {}).get("id") or "") or None
        return body

    def use_token(self, token: str, tenant_id: str) -> None:
        self.access_token, self.tenant_id = token, tenant_id


# -- command line helpers ------------------------------------------------------------------------------------------


def add_connection_args(parser: Any) -> None:
    parser.add_argument("--api", default=os.environ.get("HAWK_API_URL", DEFAULT_API_URL), help=f"Hawk AI API base URL (env HAWK_API_URL; default {DEFAULT_API_URL})")
    parser.add_argument("--email", default=os.environ.get("HAWK_EMAIL", ""), help="sign-in email (env HAWK_EMAIL); the password comes from HAWK_PASSWORD or a prompt, never a flag")
    parser.add_argument("--tenant", default=os.environ.get("HAWK_TENANT_ID", ""), help="organisation (tenant) id; default: the account's first")
    parser.add_argument("--ca-file", default=os.environ.get("HAWK_CA_FILE", ""), help="CA certificate to trust for an https API URL")
    parser.add_argument("--insecure-localhost", action="store_true", help="skip the certificate check for https://localhost (self-signed); prefer --ca-file")
    parser.add_argument("--state-file", default=os.environ.get("HAWK_DEMO_STATE", DEFAULT_STATE_FILE), help=f"where the demo keeps its ids and app keys, 0600 (env HAWK_DEMO_STATE; default {DEFAULT_STATE_FILE})")
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("HAWK_DEMO_TIMEOUT", "1800")), help="seconds to wait for one API call (a live red-team run on a laptop CPU takes minutes; default 1800)")


def client_from_args(args: Any, *, sign_in: bool = True, transport: Optional[Transport] = None) -> HawkClient:
    if getattr(args, "insecure_localhost", False) and not is_https_localhost(args.api):
        raise SystemExit("--insecure-localhost is only for https://localhost; use --ca-file for other hosts.")
    client = HawkClient(args.api, transport=transport or urllib_transport(ca_file=args.ca_file or None, insecure=bool(getattr(args, "insecure_localhost", False)), timeout=float(getattr(args, "timeout", 180.0))))
    if not sign_in:
        return client
    token = os.environ.get("HAWK_ACCESS_TOKEN", "")
    if token and args.tenant:
        client.use_token(token, args.tenant)
        return client
    email = args.email or input("Hawk AI sign-in email: ").strip()
    password = os.environ.get("HAWK_PASSWORD") or getpass.getpass(f"Password for {email}: ")
    client.login(email, password, tenant_id=args.tenant or None)
    return client


# -- the demo state file --------------------------------------------------------------------------------------------


def state_path(value: str) -> Path:
    return Path(os.path.expanduser(value))


def load_state(value: str) -> Dict[str, Any]:
    path = state_path(value)
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        raise SystemExit(f"{path} is not valid JSON; delete it and run setup_demo.py again.")


def save_state(value: str, state: Dict[str, Any]) -> Path:
    """Write the state file readable by its owner only (0600), atomically."""

    path = state_path(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:  # Windows: the file is in the user's own profile folder
        pass
    return path


def app_key_for(state: Dict[str, Any], system: str) -> str:
    """The app key of ``system`` ("assistant" or "agent"): env HAWK_DEMO_ASSISTANT_KEY / HAWK_DEMO_AGENT_KEY first,
    then the state file."""

    env = os.environ.get(f"HAWK_DEMO_{system.upper()}_KEY", "").strip()
    if env:
        return env
    return str(((state.get("systems") or {}).get(system) or {}).get("app_key") or "")


# -- printing -------------------------------------------------------------------------------------------------------


def say(text: str = "") -> None:
    print(text, flush=True)


def heading(text: str) -> None:
    say("")
    say(text)
    say("-" * min(len(text), 100))


def decisions_table(checks: List[Dict[str, Any]]) -> List[str]:
    """One line per output check: id, decision, the first reason."""

    lines = []
    for check in checks or []:
        if not check.get("applicable", True) and check.get("decision") == "allow":
            mark = "n/a"
        else:
            mark = str(check.get("decision") or "?")
        reasons = check.get("reasons") or ([check.get("reason")] if check.get("reason") else [])
        reason = f"  ({short(reasons[0], 110)})" if reasons and reasons[0] else ""
        lines.append(f"    {str(check.get('check_id')):<30} {mark:<8}{reason}")
    return lines


def wrap(text: str, indent: str = "    ", width: int = 100) -> str:
    import textwrap

    return "\n".join(textwrap.fill(line, width=width, initial_indent=indent, subsequent_indent=indent) if line.strip() else "" for line in str(text or "").splitlines() or [""])


def fail(message: str) -> None:
    print(f"! {message}", file=sys.stderr, flush=True)
