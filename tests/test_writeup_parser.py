import pytest

from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES
from tools.writeup_parser import (
    WriteupParseError,
    parse_writeup,
)


def pad_to_size(content: bytes, size: int) -> bytes:
    assert len(content) <= size
    return content + b"x" * (size - len(content))


def test_parse_valid_writeup(tmp_path):
    content = """---
id: test-001
title: Test Writeup
severity:
  value: high
tags:
  - api
  - bola
---

# Executive Summary

This is a test writeup.
"""

    file_path = tmp_path / "test-writeup.md"
    file_path.write_text(content, encoding="utf-8")

    document = parse_writeup(file_path)

    assert document.metadata["id"] == "test-001"
    assert document.metadata["title"] == "Test Writeup"
    assert document.metadata["severity"]["value"] == "high"
    assert document.metadata["tags"] == ["api", "bola"]
    assert "# Executive Summary" in document.body
    assert "This is a test writeup." in document.body


@pytest.mark.parametrize("size", [MAX_WRITEUP_SIZE_BYTES - 1, MAX_WRITEUP_SIZE_BYTES])
def test_parse_path_accepts_inputs_at_or_below_size_limit(tmp_path, size):
    source = b"---\nid: test-001\ntitle: Test\n---\n# Body\n"
    path = tmp_path / "boundary.md"
    path.write_bytes(pad_to_size(source, size))

    document = parse_writeup(path)

    assert document.metadata["id"] == "test-001"
    assert len(path.read_bytes()) == size


def test_parse_path_rejects_input_one_byte_over_limit(tmp_path):
    source = b"---\nid: test-001\ntitle: Test\n---\n"
    path = tmp_path / "oversized.md"
    path.write_bytes(pad_to_size(source, MAX_WRITEUP_SIZE_BYTES + 1))

    with pytest.raises(WriteupParseError, match="maximum input size"):
        parse_writeup(path)


def test_parse_path_rejects_oversized_invalid_utf8_before_decoding(tmp_path):
    path = tmp_path / "oversized-invalid-utf8.md"
    path.write_bytes(b"\xff" * (MAX_WRITEUP_SIZE_BYTES + 1))

    with pytest.raises(WriteupParseError, match="maximum input size"):
        parse_writeup(path)


@pytest.mark.parametrize("size", [MAX_WRITEUP_SIZE_BYTES, MAX_WRITEUP_SIZE_BYTES + 1])
def test_parse_caller_supplied_bytes_enforce_size_limit(tmp_path, size):
    source = b"---\nid: test-001\ntitle: Test\n---\n# Body\n"
    source_bytes = pad_to_size(source, size)

    if size > MAX_WRITEUP_SIZE_BYTES:
        with pytest.raises(WriteupParseError, match="maximum input size"):
            parse_writeup(tmp_path / "not-read.md", source_bytes=source_bytes)
    else:
        document = parse_writeup(tmp_path / "not-read.md", source_bytes=source_bytes)
        assert document.metadata["id"] == "test-001"


@pytest.mark.parametrize(
    "malformed",
    [
        b"\xff" * (MAX_WRITEUP_SIZE_BYTES + 1),
        b"---\n[" + b"x" * MAX_WRITEUP_SIZE_BYTES,
        b"x" * (MAX_WRITEUP_SIZE_BYTES + 1),
    ],
    ids=["invalid-utf8", "invalid-yaml", "invalid-markdown"],
)
def test_parse_rejects_oversized_malformed_bytes_before_parsing(tmp_path, malformed):
    with pytest.raises(WriteupParseError, match="maximum input size"):
        parse_writeup(tmp_path / "not-read.md", source_bytes=malformed)


def test_parse_missing_front_matter(tmp_path):
    file_path = tmp_path / "invalid.md"
    file_path.write_text(
        "# Writeup without metadata",
        encoding="utf-8",
    )

    with pytest.raises(
        WriteupParseError,
        match="YAML Front Matter not found",
    ):
        parse_writeup(file_path)


def test_parse_invalid_yaml(tmp_path):
    content = """---
id: test-001
title: [invalid yaml
---
# Body
"""

    file_path = tmp_path / "invalid-yaml.md"
    file_path.write_text(content, encoding="utf-8")

    with pytest.raises(WriteupParseError, match="Invalid YAML front matter"):
        parse_writeup(file_path)


def test_parse_deeply_nested_yaml_as_controlled_parse_error(tmp_path):
    source_bytes = (
        b"---\nvalue: "
        + b"[" * 1200
        + b"0"
        + b"]" * 1200
        + b"\n---\n"
    )

    with pytest.raises(WriteupParseError, match="Invalid YAML front matter"):
        parse_writeup(tmp_path / "deeply-nested.md", source_bytes=source_bytes)


def test_parse_invalid_yaml_does_not_echo_input_content(tmp_path):
    marker = b"AUDIT_REDACTION_MARKER"
    source_bytes = b"---\nvalue: [\"" + marker + b"\n---\n"

    with pytest.raises(WriteupParseError) as exc_info:
        parse_writeup(tmp_path / "malformed-secret.md", source_bytes=source_bytes)

    assert str(exc_info.value) == "Invalid YAML front matter"
    assert marker.decode() not in str(exc_info.value)
    assert exc_info.value.__suppress_context__


def test_parse_non_mapping_front_matter(tmp_path):
    content = """---
- item1
- item2
---
# Body
"""

    file_path = tmp_path / "non-mapping.md"
    file_path.write_text(content, encoding="utf-8")

    with pytest.raises(
        WriteupParseError,
        match="must contain a mapping",
    ):
        parse_writeup(file_path)


def test_parse_missing_file(tmp_path):
    file_path = tmp_path / "does-not-exist.md"

    with pytest.raises(WriteupParseError, match="File not found"):
        parse_writeup(file_path)

def test_parse_duplicate_yaml_keys(tmp_path):
    content = """---
id: test-001
title: Original Title
title: Overwritten Title
---
# Body
"""

    file_path = tmp_path / "duplicate-keys.md"
    file_path.write_text(content, encoding="utf-8")

    with pytest.raises(
        WriteupParseError,
        match="Invalid YAML",
    ):
        parse_writeup(file_path)


def test_parse_unhashable_yaml_mapping_key_as_parse_error(tmp_path):
    file_path = tmp_path / "unhashable-key.md"
    file_path.write_text("---\n? [unhashable, key]\n: value\n---\n", encoding="utf-8")

    with pytest.raises(WriteupParseError, match="Invalid YAML"):
        parse_writeup(file_path)


def test_parse_invalid_utf8(tmp_path):
    file_path = tmp_path / "invalid-encoding.md"
    file_path.write_bytes(b"---\nid: test-001\n---\n\xff")

    with pytest.raises(
        WriteupParseError,
        match="Writeup is not valid UTF-8",
    ) as exc_info:
        parse_writeup(file_path)

    assert exc_info.value.__suppress_context__
