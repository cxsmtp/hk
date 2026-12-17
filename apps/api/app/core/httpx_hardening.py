"""Refuse HTTP responses that stack Content-Encoding codings (CVE-2026-142228, CVE-2026-142229).

httpx 0.29.0, the latest release, builds one decompressor for every coding a response lists in Content-Encoding and
runs them in a chain. A server Hawk AI calls (a red-team target, a connector, an identity provider, an update
registry) could list thousands of codings, or stack gzip on gzip so that each read expands many times over, and
exhaust the memory of the API or the worker. No legitimate server Hawk AI talks to sends more than one coding, so a
response with more than one is refused with ``httpx.DecodingError`` (an ``httpx.HTTPError``, which callers already
handle) before any body is decoded.

``install()`` runs when the ``app`` package is imported, so every process (API, worker, beat, on-prem gateway) has
it. Remove this module once an httpx release bounds the decoder chain itself.
"""

from __future__ import annotations

import httpx

MAX_CONTENT_CODINGS = 1
_IGNORED_CODINGS = frozenset({"", "identity"})


def _codings(response: httpx.Response) -> list[str]:
    values = response.headers.get_list("content-encoding", split_commas=True)
    return [value.strip().lower() for value in values if value.strip().lower() not in _IGNORED_CODINGS]


def install() -> None:
    original = httpx.Response._get_content_decoder
    if getattr(original, "_hawk_bounded", False):
        return

    def _bounded_content_decoder(self: httpx.Response):  # type: ignore[no-untyped-def]
        if not hasattr(self, "_decoder"):
            count = len(_codings(self))
            if count > MAX_CONTENT_CODINGS:
                raise httpx.DecodingError(
                    f"Refused a response with {count} Content-Encoding codings (at most {MAX_CONTENT_CODINGS}).",
                    request=getattr(self, "_request", None),
                )
        return original(self)

    _bounded_content_decoder._hawk_bounded = True  # type: ignore[attr-defined]
    httpx.Response._get_content_decoder = _bounded_content_decoder  # type: ignore[method-assign]
