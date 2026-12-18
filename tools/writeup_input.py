"""Bounded byte input helpers for untrusted writeup files."""

from __future__ import annotations

import os
import stat
from pathlib import Path


MAX_WRITEUP_SIZE_BYTES = 5 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024


class WriteupInputTooLargeError(ValueError):
    """Raised when writeup bytes exceed the supported input limit."""


class WriteupInputChangedError(ValueError):
    """Raised when a writeup changes while its bounded snapshot is read."""


def check_writeup_size(source_bytes: bytes) -> bytes:
    """Return bytes if they fit the input limit, otherwise reject them."""
    if not isinstance(source_bytes, bytes):
        raise TypeError("source_bytes must be bytes")
    source_view = memoryview(source_bytes)
    if source_view.nbytes > MAX_WRITEUP_SIZE_BYTES:
        raise WriteupInputTooLargeError(
            "Writeup exceeds maximum input size of "
            f"{MAX_WRITEUP_SIZE_BYTES} bytes"
        )
    # Normalize subclasses so overridden __len__ or decode methods cannot
    # bypass the validated buffer size or alter the bytes that are parsed.
    return source_bytes if type(source_bytes) is bytes else source_view.tobytes()


def read_writeup_bytes(path: Path) -> bytes:
    """Read a regular writeup file without reading more than the size limit."""
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    file_descriptor = os.open(path, flags)
    try:
        before = os.fstat(file_descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise OSError("Writeup input must be a regular file")
        if before.st_size > MAX_WRITEUP_SIZE_BYTES:
            raise WriteupInputTooLargeError(
                "Writeup exceeds maximum input size of "
                f"{MAX_WRITEUP_SIZE_BYTES} bytes"
            )

        chunks: list[bytes] = []
        bytes_read = 0
        while bytes_read < MAX_WRITEUP_SIZE_BYTES:
            requested = min(_READ_CHUNK_BYTES, MAX_WRITEUP_SIZE_BYTES - bytes_read)
            try:
                chunk = os.read(file_descriptor, requested)
            except InterruptedError:
                continue
            if not chunk:
                break
            chunks.append(chunk)
            bytes_read += len(chunk)

        after = os.fstat(file_descriptor)
        if after.st_size > MAX_WRITEUP_SIZE_BYTES:
            raise WriteupInputTooLargeError(
                "Writeup exceeds maximum input size of "
                f"{MAX_WRITEUP_SIZE_BYTES} bytes"
            )

        unchanged = (
            before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns
            and before.st_ctime_ns == after.st_ctime_ns
        )
        if not unchanged or bytes_read != after.st_size:
            raise WriteupInputChangedError(
                "Writeup changed while being read; retry processing"
            )

        return b"".join(chunks)
    finally:
        os.close(file_descriptor)
