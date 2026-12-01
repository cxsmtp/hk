"""Hawk AI's emails never carry a MIME boundary that a card-number scanner would report (mailer.letter_boundaries)."""

from __future__ import annotations

import re
import secrets
from email.message import EmailMessage

from app.services import mailer

DIGIT_RUN = re.compile(r"\d{13,}")


def _luhn_valid(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return total % 10 == 0


def test_default_boundary_can_pass_the_card_checksum():
    # Why the fix exists: Python's own boundary is 15 "=" and up to 19 random digits.
    hits = 0
    for _ in range(200):
        message = EmailMessage()
        message.set_content("text")
        message.add_alternative("<p>html</p>", subtype="html")
        raw = message.as_string()
        hits += any(_luhn_valid(run) for run in DIGIT_RUN.findall(raw))
    assert hits > 0


def test_system_email_boundaries_are_letters_only():
    for _ in range(200):
        message = mailer.system_email(subject="Backup finished", lines=["All good."], facts=[("Size", "12 MB")], footer="Hawk AI")
        raw = message.as_string()
        assert not DIGIT_RUN.findall(raw), raw[:400]
        boundaries = [part.get_boundary() for part in message.walk() if part.is_multipart()]
        assert boundaries and all(b and re.fullmatch(r"hawk-[A-Za-z]{32}", b) for b in boundaries)


def test_attachment_messages_get_letter_boundaries_too():
    message = EmailMessage()
    message.set_content("see attached")
    message.add_attachment(secrets.token_bytes(64), maintype="application", subtype="octet-stream", filename="x.bin")
    mailer.letter_boundaries(message)
    assert re.fullmatch(r"hawk-[A-Za-z]{32}", message.get_boundary() or "")
