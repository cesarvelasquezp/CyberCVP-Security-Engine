"""Secure read-only file access for Linux."""

import os
import stat
from contextlib import contextmanager
from pathlib import Path


def file_identity(metadata):
    """Return metadata used to detect file changes."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


@contextmanager
def open_regular_file(file_path: str | Path):
    """Open a regular file without following symlinks."""

    path = Path(file_path)

    if ".." in path.parts:
        raise ValueError("Parent traversal is not allowed")

    directory_flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    file_flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | os.O_CLOEXEC
    )

    directory_fd = None
    file_fd = None

    try:
        try:
            directory_fd = os.open(
                "/" if path.is_absolute() else ".",
                directory_flags,
            )

            parts = (
                path.parts[1:]
                if path.is_absolute()
                else path.parts
            )

            if not parts:
                raise ValueError("A regular file is required")

            for component in parts[:-1]:
                next_fd = os.open(
                    component,
                    directory_flags,
                    dir_fd=directory_fd,
                )

                os.close(directory_fd)
                directory_fd = next_fd

            file_fd = os.open(
                parts[-1],
                file_flags,
                dir_fd=directory_fd,
            )

        except OSError as exc:
            raise ValueError("Cannot safely open file") from exc

        before = os.fstat(file_fd)

        if not stat.S_ISREG(before.st_mode):
            raise ValueError("A regular file is required")

        with os.fdopen(file_fd, "rb") as stream:
            file_fd = None

            yield stream

            after = os.fstat(stream.fileno())

            if file_identity(before) != file_identity(after):
                raise RuntimeError(
                    "File changed during analysis"
                )

            try:
                current = os.stat(
                    parts[-1],
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )
            except OSError as exc:
                raise RuntimeError(
                    "File path changed during analysis"
                ) from exc

            if file_identity(after) != file_identity(current):
                raise RuntimeError(
                    "File path changed during analysis"
                )

    finally:
        if file_fd is not None:
            os.close(file_fd)

        if directory_fd is not None:
            os.close(directory_fd)
