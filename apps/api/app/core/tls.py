"""TLS client contexts that check certificates the way Hawk AI always has.

Python 3.13 turned on OpenSSL's strict X.509 mode (ssl.VERIFY_X509_STRICT) in ssl.create_default_context. It adds
RFC 5280 profile checks on top of the usual ones: among them, every certificate that is not self-signed must name its
issuer's key (an Authority Key Identifier). Many company TLS-inspection proxies mint certificates without one, and
trusting a company's root so that Hawk AI works behind such a proxy is what Settings > Network is for. So Hawk AI clears
that one flag, as Python 3.11 and 3.12 did. The chain is still built to a trusted root, and signatures, validity dates
and the host name are still checked.
"""

from __future__ import annotations

import ssl


def without_strict_x509(context: ssl.SSLContext) -> ssl.SSLContext:
    """The same context, without the RFC 5280 profile checks Python 3.13 added by default."""

    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


def client_context(
    purpose: ssl.Purpose = ssl.Purpose.SERVER_AUTH,
    *,
    cafile: str | None = None,
    cadata: str | bytes | None = None,
) -> ssl.SSLContext:
    """ssl.create_default_context(...), checking certificates as above."""

    options: dict = {"purpose": purpose}
    if cafile is not None:
        options["cafile"] = cafile
    if cadata is not None:
        options["cadata"] = cadata
    return without_strict_x509(ssl.create_default_context(**options))
