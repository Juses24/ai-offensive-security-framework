
#!/usr/bin/env python3

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from tools.writeup_input import (
    WriteupInputChangedError,
    WriteupInputTooLargeError,
    check_writeup_size,
    read_writeup_bytes,
)


FRONT_MATTER_PATTERN = re.compile(
    r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)",
    re.DOTALL,
)


class WriteupParseError(Exception):
    """Raised when a Markdown writeup cannot be parsed."""


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""

    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)

        mapping = {}

        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)

            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate key: {key!r}",
                    key_node.start_mark,
                )

            mapping[key] = self.construct_object(
                value_node,
                deep=deep,
            )

        return mapping


@dataclass
class WriteupDocument:
    path: Path
    metadata: dict[str, Any]
    body: str
    source_sha256: str | None = None


def parse_writeup(
    path: Path,
    *,
    source_bytes: bytes | None = None,
) -> WriteupDocument:
    """
    Parse a Markdown writeup into metadata and body.

    Extracts YAML Front Matter without validating
    the writeup schema.
    """

    if source_bytes is None and not path.is_file():
        raise WriteupParseError(f"File not found: {path}")

    try:
        if source_bytes is None:
            source_bytes = read_writeup_bytes(path)
        else:
            source_bytes = check_writeup_size(source_bytes)
    except (WriteupInputTooLargeError, WriteupInputChangedError, TypeError) as exc:
        raise WriteupParseError(str(exc)) from exc
    except OSError as exc:
        raise WriteupParseError(f"Unable to read writeup: {exc}") from exc

    try:
        content = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WriteupParseError(f"Unable to read writeup: {exc}") from exc

    match = FRONT_MATTER_PATTERN.match(content)

    if not match:
        raise WriteupParseError("YAML Front Matter not found")

    try:
        metadata = yaml.load(
            match.group(1),
            Loader=UniqueKeyLoader,
        )
    except (yaml.YAMLError, TypeError) as exc:
        raise WriteupParseError(
            f"Invalid YAML: {exc}"
        ) from exc

    if not isinstance(metadata, dict):
        raise WriteupParseError(
            "YAML Front Matter must contain a mapping"
        )

    body = content[match.end():].lstrip("\r\n")

    return WriteupDocument(
        path=path,
        metadata=metadata,
        body=body,
        source_sha256=hashlib.sha256(source_bytes).hexdigest(),
    )

