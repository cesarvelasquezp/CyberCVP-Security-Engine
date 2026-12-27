"""Digital evidence registration."""

import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .integrity import _hash_stream
from .file_analyzer import identify_header
from .safe_io import open_regular_file


def register_evidence(
    file_path: str | Path, *, max_bytes: int | None = None
) -> dict:
    """Create a structured evidence record."""
    path = Path(file_path)

    if max_bytes is not None and (type(max_bytes) is not int or max_bytes < 0):
        raise ValueError("Invalid byte limit")

    # Read the header and hash the complete file through one descriptor.
    with open_regular_file(path) as stream:
        if max_bytes is not None and os.fstat(stream.fileno()).st_size > max_bytes:
            raise ValueError("File exceeds byte limit")
        header = stream.read(16)
        file_type = identify_header(header)
        sha256 = _hash_stream(stream, prefix=header, max_bytes=max_bytes)
        size_bytes = os.fstat(stream.fileno()).st_size

    return {
        "evidence_id": str(uuid4()),
        "filename": path.name,
        "size_bytes": size_bytes,
        "sha256": sha256,
        "file_type": file_type,
        "registered_at": datetime.now(
            timezone.utc
        ).isoformat(),
    }
