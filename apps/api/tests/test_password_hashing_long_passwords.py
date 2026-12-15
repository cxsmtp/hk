from __future__ import annotations

import bcrypt

from app.core.security import BCRYPT_MAX_PASSWORD_BYTES, get_password_hash, verify_password


def test_a_password_longer_than_bcrypt_reads_still_hashes_and_signs_in() -> None:
    long_password = "correct horse battery staple " * 5  # 145 bytes
    hashed = get_password_hash(long_password)

    assert verify_password(long_password, hashed)
    assert not verify_password("wrong", hashed)


def test_a_hash_made_by_the_old_truncating_bcrypt_still_verifies() -> None:
    # bcrypt 4 hashed only the first 72 bytes; a hash stored then must keep working.
    long_password = "é" * 60  # 120 bytes in UTF-8
    stored = bcrypt.hashpw(long_password.encode("utf-8")[:BCRYPT_MAX_PASSWORD_BYTES], bcrypt.gensalt()).decode()

    assert verify_password(long_password, stored)


def test_short_passwords_are_unchanged() -> None:
    hashed = get_password_hash("s3cret!")

    assert verify_password("s3cret!", hashed)
    assert not verify_password("s3cret", hashed)
    assert not verify_password("s3cret!", "not-a-bcrypt-hash")
