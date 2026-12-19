"""Tests for binary file identification."""

import pytest

from cybercvp.file_analyzer import identify_file


@pytest.mark.parametrize(
    "content, expected",
    [
        (b"\x7fELF", "ELF"),
        (b"MZ", "MZ"),
        (b"%PDF-1.7", "PDF"),
        (b"PK\x03\x04", "ZIP"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"\xff\xd8\xff", "JPEG"),
        (b"unknown content", "UNKNOWN"),
        (b"", "UNKNOWN"),
    ],
)
def test_file_signature(tmp_path, content, expected):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(content)

    assert identify_file(sample) == expected


def test_disguised_extension(tmp_path):
    sample = tmp_path / "document.txt"
    sample.write_bytes(b"%PDF-1.7")

    assert identify_file(sample) == "PDF"


def test_missing_file(tmp_path):
    with pytest.raises(ValueError):
        identify_file(tmp_path / "missing.bin")


def test_directory(tmp_path):
    with pytest.raises(ValueError):
        identify_file(tmp_path)


def test_symbolic_link(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ")

    link = tmp_path / "link.bin"
    link.symlink_to(sample)

    with pytest.raises(ValueError):
        identify_file(link)
