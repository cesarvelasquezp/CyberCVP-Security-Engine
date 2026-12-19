"""Integration regression tests with synthetic local files only."""

import hashlib
import os

import pytest

from cybercvp.integrity import calculate_sha256
from cybercvp.file_analyzer import identify_file
from cybercvp.evidence import register_evidence


@pytest.mark.parametrize("operation", [
    calculate_sha256, identify_file, register_evidence,
])
@pytest.mark.parametrize("kind", ["file_link", "parent_link", "fifo", "parent_traversal"])
def test_reject_unsafe_file_paths(tmp_path, operation, kind):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sample = real_dir / "sample.bin"
    sample.write_bytes(b"synthetic evidence")

    if kind == "file_link":
        target = tmp_path / "link.bin"
        target.symlink_to(sample)
    elif kind == "parent_link":
        link = tmp_path / "link"
        link.symlink_to(real_dir, target_is_directory=True)
        target = link / sample.name
    elif kind == "fifo":
        target = tmp_path / "pipe"
        os.mkfifo(target)
    else:
        target = real_dir / ".." / "real" / sample.name

    with pytest.raises(ValueError):
        operation(target)


@pytest.mark.parametrize("data, expected_type", [
    (b"%PDF-1.7" + b"A" * 70000, "PDF"),
    (b"", "UNKNOWN"),
])
def test_evidence_consistency(tmp_path, data, expected_type):
    sample = tmp_path / "synthetic.bin"
    sample.write_bytes(data)
    expected = hashlib.sha256(data).hexdigest()

    record = register_evidence(sample)
    assert record["sha256"] == expected
    assert record["size_bytes"] == len(data)
    assert record["file_type"] == expected_type
    assert calculate_sha256(sample) == expected
    assert identify_file(sample) == expected_type
