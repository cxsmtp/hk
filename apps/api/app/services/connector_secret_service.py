"""Connector secrets, encrypted at rest with Fernet.

Keys: CONNECTOR_SECRETS_KEY is the original passphrase. HAWK_CONNECTOR_KEYS (a comma list, newest first) adds keys for
rotation: new secrets are encrypted with the newest key and any listed key (then CONNECTOR_SECRETS_KEY) still
decrypts. Each passphrase is stretched with PBKDF2 (CONNECTOR_SECRETS_KDF_SALT, ..._ITERATIONS) once per process.
"""

from __future__ import annotations

import base64
import hashlib
import json
from functools import lru_cache
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from app.core.config import settings


@lru_cache(maxsize=16)
def _derived(passphrase: str, salt: str, iterations: int) -> bytes:
    # PBKDF2 is slow on purpose: derive once per key, not once per secret.
    derived = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt.encode("utf-8"), iterations, dklen=32)
    return base64.urlsafe_b64encode(derived)


def key_passphrases() -> list[str]:
    """Every passphrase in use, newest first, without repeats: HAWK_CONNECTOR_KEYS, then CONNECTOR_SECRETS_KEY."""

    listed = [part.strip() for part in str(settings.hawk_connector_keys or "").split(",") if part.strip()]
    ordered: list[str] = []
    for passphrase in [*listed, str(settings.connector_secrets_key or "")]:
        if passphrase and passphrase not in ordered:
            ordered.append(passphrase)
    return ordered


def _fernets() -> list[Fernet]:
    salt, iterations = settings.connector_secrets_kdf_salt, int(settings.connector_secrets_kdf_iterations)
    return [Fernet(_derived(passphrase, salt, iterations)) for passphrase in key_passphrases()]


def _fernet() -> MultiFernet:
    """Encrypts with the newest key; decrypts with any key still configured."""

    return MultiFernet(_fernets())


def key_index(token: str | None) -> int | None:
    """Which configured key (0 = newest) opens this token, or None when none does."""

    if not token:
        return None
    raw = str(token).encode("utf-8")
    for index, fernet in enumerate(_fernets()):
        try:
            fernet.decrypt(raw)
        except InvalidToken:
            continue
        return index
    return None


def rotate_token(token: str) -> str:
    """The same secret, encrypted again with the newest key. Raises InvalidToken when no configured key opens it."""

    return _fernet().rotate(str(token).encode("utf-8")).decode("utf-8")


def encrypt_connector_secrets(payload: dict[str, Any] | None) -> str | None:
    if not payload:
        return None
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    token = _fernet().encrypt(raw)
    return token.decode("utf-8")


def decrypt_connector_secrets(encrypted_payload: str | None) -> dict[str, Any]:
    if not encrypted_payload:
        return {}
    try:
        decrypted = _fernet().decrypt(encrypted_payload.encode("utf-8"))
    except InvalidToken as exc:
        raise ValueError("Unable to decrypt connector secrets payload") from exc
    return json.loads(decrypted.decode("utf-8"))
