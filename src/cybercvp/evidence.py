"""Digital evidence registration."""

import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .integrity import _hash_stream
from .file_analyzer import identify_header
from .safe_io import open_regular_file


def register_evidence(file_path: str | Path) -> dict:
    """Create a structured evidence record."""
    path = Path(file_path)

    # Read the header and hash the complete file through one descriptor.
    with open_regular_file(path) as stream:
        header = stream.read(16)
        file_type = identify_header(header)
        sha256 = _hash_stream(stream, prefix=header)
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
