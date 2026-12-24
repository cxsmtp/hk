from __future__ import annotations

import base64
import hashlib
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings
from app.services.pci_controls import scrub_pan


PROMPT_ENCRYPTION_PREFIX = "enc:v1:"


@lru_cache(maxsize=8)
def _derived_key(source: str, salt: str, iterations: int) -> bytes:
    # PBKDF2 is slow on purpose: derive once per key, not once per row (stored prompt text is decrypted on read).
    derived = hashlib.pbkdf2_hmac("sha256", source.encode("utf-8"), salt.encode("utf-8"), iterations, dklen=32)
    return base64.urlsafe_b64encode(derived)


def _fernet() -> Fernet:
    # Keep the key source explicit and environment-controlled.
    source = settings.enforcement_payloads_key or settings.connector_secrets_key
    return Fernet(_derived_key(source, settings.connector_secrets_kdf_salt, int(settings.connector_secrets_kdf_iterations)))


def encrypt_enforcement_prompt(prompt: str | None) -> str:
    """The prompt, encrypted for the enforcement record. A card number in it is masked first (``[card ending 1111]``,
    app/services/pci_controls.py): encryption is not a reason to keep a full PAN (PCI DSS 3.3, 3.4). Hashes of the
    prompt (``prompt_hash``) are computed by the callers from the original text, before this."""

    raw = str(scrub_pan(str(prompt or ""), boundary="db:enforcement_prompt")).encode("utf-8")
    token = _fernet().encrypt(raw).decode("utf-8")
    return f"{PROMPT_ENCRYPTION_PREFIX}{token}"


def decrypt_enforcement_prompt(payload: str | None) -> str:
    token = str(payload or "")
    if not token:
        return ""
    if not token.startswith(PROMPT_ENCRYPTION_PREFIX):
        return token
    cipher_text = token[len(PROMPT_ENCRYPTION_PREFIX) :]
    try:
        decrypted = _fernet().decrypt(cipher_text.encode("utf-8"))
    except InvalidToken:
        return ""
    return decrypted.decode("utf-8")


def encrypt_transient_payload(value: str | None) -> str:
    """Content that has to pass through the task queue (a file for OCR): encrypted with the same key, never masked
    (the worker needs it as it is), so the broker and the result backend never hold it in the clear."""

    raw = str(value or "").encode("utf-8")
    return f"{PROMPT_ENCRYPTION_PREFIX}{_fernet().encrypt(raw).decode('utf-8')}"


def decrypt_transient_payload(payload: str | None) -> str:
    return decrypt_enforcement_prompt(payload)


def encrypt_stored_prompt(prompt: str | None) -> str | None:
    """Prompt text kept by the tenant's own choice (prompt_payloads.raw_prompt): masked card numbers, then encrypted.
    Text that is already encrypted is kept as it is."""

    if prompt is None:
        return None
    text = str(prompt)
    if text.startswith(PROMPT_ENCRYPTION_PREFIX):
        return text
    return encrypt_enforcement_prompt(text)


def decrypt_stored_prompt(payload: str | None) -> str | None:
    """The stored prompt text in the clear. A row written before 0.3.73 holds plain text and is returned as it is;
    text that cannot be decrypted (another key) reads as empty."""

    if payload is None:
        return None
    return decrypt_enforcement_prompt(payload)
