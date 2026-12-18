from pathlib import Path

import pytest

import tools.writeup_input as writeup_input
from tools.writeup_input import (
    MAX_WRITEUP_SIZE_BYTES,
    WriteupInputTooLargeError,
    check_writeup_size,
    read_writeup_bytes,
)


@pytest.mark.parametrize("size", [MAX_WRITEUP_SIZE_BYTES - 1, MAX_WRITEUP_SIZE_BYTES])
def test_bounded_reader_reads_at_most_the_limit(tmp_path, monkeypatch, size):
    path = tmp_path / "bounded.md"
    path.write_bytes(b"x" * size)
    real_read = writeup_input.os.read
    observed_bytes = 0

    def tracked_read(file_descriptor, requested):
        nonlocal observed_bytes
        data = real_read(file_descriptor, requested)
        assert len(data) <= requested
        observed_bytes += len(data)
        return data

    monkeypatch.setattr(writeup_input.os, "read", tracked_read)

    result = read_writeup_bytes(path)

    assert len(result) == size
    assert observed_bytes == size
    assert observed_bytes <= MAX_WRITEUP_SIZE_BYTES


def test_file_growth_during_read_is_rejected_without_reading_over_limit(
    tmp_path, monkeypatch
):
    path = tmp_path / "growing.md"
    initial_bytes = b"x" * 1024
    path.write_bytes(initial_bytes)
    real_read = writeup_input.os.read
    grew = False
    observed_bytes = 0

    def grow_then_read(file_descriptor, requested):
        nonlocal grew, observed_bytes
        if not grew:
            grew = True
            with Path.open(path, "ab") as output:
                output.write(b"y" * (MAX_WRITEUP_SIZE_BYTES + 1 - len(initial_bytes)))
        data = real_read(file_descriptor, requested)
        observed_bytes += len(data)
        return data

    monkeypatch.setattr(writeup_input.os, "read", grow_then_read)

    with pytest.raises(WriteupInputTooLargeError, match="maximum input size"):
        read_writeup_bytes(path)

    assert observed_bytes == MAX_WRITEUP_SIZE_BYTES
    assert observed_bytes <= MAX_WRITEUP_SIZE_BYTES


def test_bytes_subclass_cannot_lie_about_its_buffer_size():
    class LyingBytes(bytes):
        def __len__(self):
            return 1

    source_bytes = LyingBytes(b"x" * (MAX_WRITEUP_SIZE_BYTES + 1))

    with pytest.raises(WriteupInputTooLargeError, match="maximum input size"):
        check_writeup_size(source_bytes)
