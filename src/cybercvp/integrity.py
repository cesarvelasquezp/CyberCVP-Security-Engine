"""File integrity verification using SHA-256."""

import hashlib
import hmac
import re
from pathlib import Path
from typing import BinaryIO

from .safe_io import open_regular_file


def _hash_stream(stream: BinaryIO, prefix: bytes = b"") -> str:
    """Hash bytes already consumed and the remaining stream."""
    digest = hashlib.sha256(prefix)
    for chunk in iter(lambda: stream.read(65536), b""):
        digest.update(chunk)
    return digest.hexdigest()


def calculate_sha256(file_path: str | Path) -> str:
    """Calculate SHA-256 using a checked read-only descriptor."""
    with open_regular_file(file_path) as stream:
        return _hash_stream(stream)


def verify_sha256(
    file_path: str | Path,
    expected_hash: str
) -> bool:
    """Compare a file digest with an expected SHA-256."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash):
        raise ValueError("Invalid SHA-256 digest")

    actual_hash = calculate_sha256(file_path)

    return hmac.compare_digest(
        actual_hash,
        expected_hash.lower()
    )
