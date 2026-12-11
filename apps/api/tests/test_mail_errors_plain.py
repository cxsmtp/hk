"""The email settings' Test connection says what went wrong in plain words: never "[Errno -2] Name or service not
known" or another operating-system code (D-016)."""

from __future__ import annotations

import smtplib
import socket

import pytest

from app.services import mailer

SMTP = mailer.Smtp(host="smtp.invalid.example", port=587, require_auth=False)


def _fail_with(monkeypatch, error: BaseException) -> str:
    def connect(_smtp):
        raise error

    monkeypatch.setattr(mailer, "_connect", connect)
    with pytest.raises(mailer.MailError) as raised:
        mailer.test_connection(SMTP)
    return str(raised.value)


def test_an_unknown_host_name_is_named_plainly(monkeypatch) -> None:
    message = _fail_with(monkeypatch, socket.gaierror(-2, "Name or service not known"))
    assert "smtp.invalid.example could not be found" in message
    assert "Errno" not in message


def test_other_system_errors_lose_their_errno(monkeypatch) -> None:
    message = _fail_with(monkeypatch, OSError(113, "No route to host"))
    assert message == "The mail server could not be reached: No route to host."


def test_a_refused_smtp_reply_reads_as_the_server_s_answer(monkeypatch) -> None:
    message = _fail_with(monkeypatch, smtplib.SMTPConnectError(554, b"Access denied"))
    assert message == "The mail server could not be reached: The mail server answered 554: Access denied."


def test_a_closed_connection_says_what_to_check(monkeypatch) -> None:
    message = _fail_with(monkeypatch, smtplib.SMTPServerDisconnected("Connection unexpectedly closed"))
    assert "closed the connection" in message
