"""Sign the AI site catalogue shipped with the server (app/catalogue/site_profiles.json).

The server checks the signature when it loads the catalogue (app/services/extension_catalogue.py) against the public
keys pinned there (CATALOGUE_SIGNING_KEYS): a catalogue file changed on a deployed server without a new signature is
not used, and the extension keeps its own built-in copy.

    # Copy the extension's built-in catalogue to the server, and sign it:
    python apps/api/scripts/sign_site_catalogue.py --from-extension --key /secure/place/site-catalogue-signing.pem

    # A new signing key (its public key is printed, to add to CATALOGUE_SIGNING_KEYS):
    python apps/api/scripts/sign_site_catalogue.py --new-key /secure/place/site-catalogue-signing.pem

The private key never goes into the repository or an image: keep it where release keys are kept.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

API = Path(__file__).resolve().parents[1]
REPO = API.parents[1]
CATALOGUE = API / "app" / "catalogue" / "site_profiles.json"
SIGNATURE = API / "app" / "catalogue" / "site_profiles.sig.json"
EXTENSION_COPY = REPO / "extension" / "src" / "catalogue" / "site-profiles.default.json"
FORMAT = "hawk-site-catalogue-signature/v1"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def canonical(document: object) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def key_id(public_key: ed25519.Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def new_key(path: Path) -> None:
    if path.exists():
        sys.exit(f"{path} exists: not overwriting a key")
    private = ed25519.Ed25519PrivateKey.generate()
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    public = private.public_key()
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    print(f'"{key_id(public)}": "{b64url(raw)}",  # add to CATALOGUE_SIGNING_KEYS')


def sign(key_path: Path) -> None:
    private = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private, ed25519.Ed25519PrivateKey):
        sys.exit("the signing key must be an Ed25519 private key")
    document = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    message = canonical(document)
    envelope = {
        "format": FORMAT,
        "alg": "EdDSA",
        "kid": key_id(private.public_key()),
        "version": document["version"],
        "digest": hashlib.sha256(message).hexdigest(),
        "signature": b64url(private.sign(message)),
    }
    SIGNATURE.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    print(f"signed {CATALOGUE.name} {document['version']} with key {envelope['kid']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--key", type=Path, help="the Ed25519 private key (PEM) to sign with")
    parser.add_argument("--new-key", type=Path, help="make a new Ed25519 private key at this path and print its public key")
    parser.add_argument("--from-extension", action="store_true", help="copy the extension's built-in catalogue first")
    args = parser.parse_args()
    if args.new_key:
        new_key(args.new_key)
        return
    if not args.key:
        parser.error("--key is needed to sign")
    if args.from_extension:
        CATALOGUE.write_text(EXTENSION_COPY.read_text(encoding="utf-8"), encoding="utf-8")
    sign(args.key)


if __name__ == "__main__":
    main()
