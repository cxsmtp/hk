"""Hawk AI's TLS client contexts check certificates as Python 3.11 did, on every Python it runs on (app/core/tls.py)."""

from __future__ import annotations

import ssl

from app.core import tls
from app.services import trust_store


def test_the_strict_x509_profile_is_off_and_everything_else_is_checked():
    context = tls.client_context()
    assert not context.verify_flags & ssl.VERIFY_X509_STRICT
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_the_outbound_context_uses_it(tmp_path):
    context = trust_store.outbound_ssl_context(tmp_path)
    assert not context.verify_flags & ssl.VERIFY_X509_STRICT
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True


def test_ca_data_and_purpose_are_passed_on():
    context = tls.client_context(ssl.Purpose.SERVER_AUTH, cadata=None)
    assert context.verify_mode == ssl.CERT_REQUIRED
    server_side = tls.client_context(ssl.Purpose.CLIENT_AUTH)
    assert server_side.check_hostname is False
