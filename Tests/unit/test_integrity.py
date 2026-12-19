"""Unit tests for the CyberCVP integrity module."""

import pytest

from cybercvp.integrity import (
    calculate_sha256,
    verify_sha256,
)

EXPECTED = (
    "ba7816bf8f01cfea414140de5dae2223"
    "b00361a396177a9cb410ff61f20015ad"
)


def test_known_sha256(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")
    assert calculate_sha256(sample) == EXPECTED


def test_valid_integrity(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")
    assert verify_sha256(sample, EXPECTED)


def test_modified_file(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"modified")
    assert not verify_sha256(sample, EXPECTED)


def test_missing_file(tmp_path):
    with pytest.raises(ValueError):
        calculate_sha256(tmp_path / "missing.txt")


def test_invalid_hash(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    with pytest.raises(ValueError):
        verify_sha256(sample, "invalid")


def test_directory(tmp_path):
    with pytest.raises(ValueError):
        calculate_sha256(tmp_path)


def test_symbolic_link(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    link = tmp_path / "link.txt"
    link.symlink_to(sample)

    with pytest.raises(ValueError):
        calculate_sha256(link)


def test_uppercase_hash(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")
    assert verify_sha256(sample, EXPECTED.upper())
