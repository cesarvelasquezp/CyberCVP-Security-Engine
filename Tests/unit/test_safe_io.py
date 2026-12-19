"""Security tests for controlled file access."""

import os

import pytest

from cybercvp.safe_io import open_regular_file


def test_regular_file(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"CyberCVP")

    with open_regular_file(sample) as stream:
        assert stream.read() == b"CyberCVP"


def test_missing_file(tmp_path):
    with pytest.raises(ValueError):
        with open_regular_file(tmp_path / "missing"):
            pass


def test_directory(tmp_path):
    with pytest.raises(ValueError):
        with open_regular_file(tmp_path):
            pass


def test_symbolic_link(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    link = tmp_path / "link.txt"
    link.symlink_to(sample)

    with pytest.raises(ValueError):
        with open_regular_file(link):
            pass


def test_parent_symbolic_link(tmp_path):
    directory = tmp_path / "real"
    directory.mkdir()

    sample = directory / "sample.txt"
    sample.write_bytes(b"abc")

    link = tmp_path / "linked"
    link.symlink_to(directory, target_is_directory=True)

    with pytest.raises(ValueError):
        with open_regular_file(link / "sample.txt"):
            pass


def test_fifo_rejected(tmp_path):
    fifo = tmp_path / "test_fifo"
    os.mkfifo(fifo)

    with pytest.raises(ValueError):
        with open_regular_file(fifo):
            pass


def test_parent_traversal(tmp_path):
    with pytest.raises(ValueError):
        with open_regular_file(tmp_path / ".." / "sample"):
            pass


def test_concurrent_modification(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    with pytest.raises(RuntimeError):
        with open_regular_file(sample) as stream:
            stream.read()
            sample.write_bytes(b"modified")


def test_file_replacement(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"original")

    replacement = tmp_path / "replacement.txt"
    replacement.write_bytes(b"replacement")

    with pytest.raises(RuntimeError):
        with open_regular_file(sample) as stream:
            stream.read()
            os.replace(replacement, sample)


def test_read_only(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    with open_regular_file(sample) as stream:
        assert stream.writable() is False


def test_descriptor_closed(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    with open_regular_file(sample) as stream:
        descriptor = stream.fileno()

    with pytest.raises(OSError):
        os.fstat(descriptor)


def test_non_inheritable_descriptor(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    with open_regular_file(sample) as stream:
        assert not os.get_inheritable(stream.fileno())
