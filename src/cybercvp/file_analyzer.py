"""Basic file identification using binary signatures."""

from pathlib import Path

from .safe_io import open_regular_file

SIGNATURES = (
    (b"\x7fELF", "ELF"),
    (b"MZ", "MZ"),
    (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
)


def identify_header(header: bytes) -> str:
    """Identify a file from its initial bytes."""
    for signature, file_type in SIGNATURES:
        if header.startswith(signature):
            return file_type

    return "UNKNOWN"


def identify_file(file_path: str | Path) -> str:
    """Identify a file using a checked read-only descriptor."""
    with open_regular_file(file_path) as stream:
        return identify_header(stream.read(16))
