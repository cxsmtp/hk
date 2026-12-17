from __future__ import annotations

import gzip

import httpx
import pytest

import app  # noqa: F401 - importing the package installs the guard
from app.core import httpx_hardening


def _client(headers: dict[str, str], body: bytes) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, headers=headers, content=body)))


def test_guard_is_installed_once_on_import() -> None:
    assert getattr(httpx.Response._get_content_decoder, "_hawk_bounded", False)
    before = httpx.Response._get_content_decoder
    httpx_hardening.install()
    assert httpx.Response._get_content_decoder is before


def test_one_coding_is_decoded() -> None:
    with _client({"content-encoding": "gzip"}, gzip.compress(b"hello")) as client:
        assert client.get("https://example.test/").content == b"hello"


def test_identity_and_no_coding_pass() -> None:
    with _client({"content-encoding": "identity"}, b"plain") as client:
        assert client.get("https://example.test/").content == b"plain"
    with _client({}, b"plain") as client:
        assert client.get("https://example.test/").content == b"plain"


def test_stacked_codings_are_refused() -> None:
    body = gzip.compress(gzip.compress(b"x" * 1024))
    with _client({"content-encoding": "gzip, gzip"}, body) as client, pytest.raises(httpx.DecodingError):
        client.get("https://example.test/")


def test_thousands_of_codings_are_refused_before_decoders_are_built() -> None:
    with _client({"content-encoding": ", ".join(["deflate"] * 5000)}, b"") as client, pytest.raises(httpx.DecodingError):
        client.get("https://example.test/")
