"""Download s6-overlay for the appliance image (infra/Dockerfile.appliance, stage "s6"), check each archive against
the SHA-256 pinned here, and unpack it into a folder that the image copies to its root.

    python fetch-s6-overlay.py <version> <amd64|arm64> <out-folder>

Standard library only (the build stage is python:3.11-slim). Nothing is unpacked unless its checksum matches. To move
to another version, take the .sha256 files published with it (each archive's own), check them against a download,
and change VERSION and SHA256 together.
"""

from __future__ import annotations

import hashlib
import io
import ssl
import sys
import tarfile
import urllib.request
from pathlib import Path

VERSION = "3.2.3.0"
SHA256 = {
    "noarch": "b720f9d9340efc8bb07528b9743813c836e4b02f8693d90241f047998b4c53cf",
    "x86_64": "a93f02882c6ed46b21e7adb5c0add86154f01236c93cd82c7d682722e8840563",
    "aarch64": "0952056ff913482163cc30e35b2e944b507ba1025d78f5becbb89367bf344581",
}
ARCH = {"amd64": "x86_64", "arm64": "aarch64"}
URL = "https://github.com/just-containers/s6-overlay/releases/download/v{version}/s6-overlay-{name}.tar.xz"


def fetch(name: str, version: str, context: ssl.SSLContext) -> bytes:
    url = URL.format(version=version, name=name)
    with urllib.request.urlopen(url, timeout=120, context=context) as response:  # noqa: S310 - a fixed https URL
        data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256[name]:
        raise SystemExit(f"s6-overlay-{name}.tar.xz: SHA-256 {digest}, expected {SHA256[name]}")
    return data


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__)
        return 2
    version, platform, out = argv[1], argv[2], Path(argv[3])
    if version != VERSION:
        raise SystemExit(f"Only s6-overlay {VERSION} is pinned here (asked for {version}).")
    if platform not in ARCH:
        raise SystemExit(f"No s6-overlay pinned for {platform}: only {', '.join(ARCH)}.")
    # A company proxy that inspects TLS: the build's CA secret, joined to the system's (SSL_CERT_FILE).
    context = ssl.create_default_context()
    out.mkdir(parents=True, exist_ok=True)
    for name in ("noarch", ARCH[platform]):
        data = fetch(name, version, context)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as archive:
            # Checked against its pinned SHA-256 above: unpacked as it is (s6-overlay's own modes and links).
            archive.extractall(out, filter="fully_trusted")
        print(f"s6-overlay-{name} {version}: SHA-256 checked, unpacked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
