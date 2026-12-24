import subprocess
import sys
from pathlib import Path

import tools.ai_osf as ai_osf
from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES


PROJECT_ROOT = Path(__file__).resolve().parents[1]

WRITEUP_PATH = (
    PROJECT_ROOT
    / "knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md"
)


def test_cli_processes_writeup_successfully():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "process",
            str(WRITEUP_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 0
    assert "Writeup processed successfully." in result.stdout
    assert "Nextcloud Out-of-Office API BOLA" in result.stdout
    assert "Broken Object Level Authorization" in result.stdout
    assert "author_reported" in result.stdout
    assert "[Evidence]" in result.stdout
    assert "Declared origin: unspecified" in result.stdout
    assert "Content SHA-256:" in result.stdout
    assert "Source document SHA-256:" in result.stdout
    assert (
        "CWE Conditional Candidates: CWE-639 [confidence=medium, status=potential, review=conditional]"
        in result.stdout
    )
    assert "CWE Suggestions: None" in result.stdout
    assert "CWE References (not suggestions): None" in result.stdout
    assert "Rationale: Broken Object Level Authorization" in result.stdout
    assert "cwe.mitre.org/data/definitions/639.html" in result.stdout


def test_cli_help_lists_process_command():
    result = subprocess.run(
        [sys.executable, "-m", "tools.ai_osf", "--help"],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 0
    assert "usage: ai-osf" in result.stdout
    assert "--version" in result.stdout
    assert "process" in result.stdout
    assert "validate" in result.stdout


def test_cli_process_help_lists_case_evidence():
    result = subprocess.run(
        [sys.executable, "-m", "tools.ai_osf", "process", "--help"],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 0
    assert "--case-evidence" in result.stdout
    assert "user_controlled_object_key" in result.stdout


def test_cli_process_accepts_explicit_case_evidence():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "process",
            "--case-evidence",
            "user_controlled_object_key",
            str(WRITEUP_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 0
    assert "CWE Suggestions: CWE-639" in result.stdout
    assert "CWE Conditional Candidates: None" in result.stdout


def test_cli_process_rejects_unknown_case_evidence():
    marker = "SENSITIVE_UNSUPPORTED_FACT"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "process",
            "--case-evidence",
            marker,
            str(WRITEUP_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode != 0
    assert "only supported evidence facts" in result.stderr
    assert marker not in result.stderr


def test_cli_version_reports_project_version():
    result = subprocess.run(
        [sys.executable, "-m", "tools.ai_osf", "--version"],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == "ai-osf 0.1.0"


def test_cli_handles_missing_writeup():
    missing_path = PROJECT_ROOT / "SENSITIVE_PATH_MARKER.md"

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "process",
            str(missing_path),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 1
    assert "ai-osf: error:" in result.stderr
    assert "SENSITIVE_PATH_MARKER" not in result.stderr


def test_cli_rejects_invalid_writeup(tmp_path):
    content = WRITEUP_PATH.read_text(encoding="utf-8")

    content = content.replace(
        'title: "Nextcloud Out-of-Office API BOLA"',
        'title: ""',
    )

    invalid_path = tmp_path / "invalid-writeup.md"
    invalid_path.write_text(content, encoding="utf-8")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "process",
            str(invalid_path),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 1
    assert "ai-osf: error:" in result.stderr
    assert "Field 'title' cannot be empty" in result.stderr


def test_cli_does_not_echo_invalid_metadata_values(tmp_path):
    content = WRITEUP_PATH.read_text(encoding="utf-8").replace(
        'value: "medium"',
        'value: "AUDIT_REDACTION_MARKER"',
    )
    writeup_path = tmp_path / "sensitive-invalid-metadata.md"
    writeup_path.write_text(content, encoding="utf-8")

    result = subprocess.run(
        [sys.executable, "-m", "tools.ai_osf", "process", str(writeup_path)],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 1
    assert "ai-osf: error:" in result.stderr
    assert "Invalid severity value" in result.stderr
    assert "AUDIT_REDACTION_MARKER" not in result.stderr


def test_cli_omits_external_evidence_url_that_may_contain_secrets(tmp_path):
    content = WRITEUP_PATH.read_text(encoding="utf-8")
    content = content.replace(
        'url: "https://hackerone.com/reports/3382343"',
        'url: "https://user:password@hackerone.com/reports/3382343?token=secret-token"',
    )
    writeup_path = tmp_path / "sensitive-source.md"
    writeup_path.write_text(content, encoding="utf-8")

    result = subprocess.run(
        [sys.executable, "-m", "tools.ai_osf", "process", str(writeup_path)],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 0
    assert "secret-token" not in result.stdout
    assert "password" not in result.stdout
    assert "External source: omitted from CLI output" in result.stdout


def test_cli_escapes_terminal_controls_in_untrusted_title(tmp_path):
    content = WRITEUP_PATH.read_text(encoding="utf-8").replace(
        'title: "Nextcloud Out-of-Office API BOLA"',
        'title: "Injected \\u001b[2J title"',
    )
    writeup_path = tmp_path / "terminal-control.md"
    writeup_path.write_text(content, encoding="utf-8")

    result = subprocess.run(
        [sys.executable, "-m", "tools.ai_osf", "process", str(writeup_path)],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 0
    assert "\x1b" not in result.stdout
    assert r"\u001b[2J" in result.stdout


def test_cli_validate_accepts_valid_writeup():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "validate",
            str(WRITEUP_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == "Valid writeup."
    assert result.stderr == ""


def test_cli_validate_rejects_invalid_writeup_without_echoing_metadata(tmp_path):
    marker = "SENSITIVE_METADATA_MARKER"
    content = WRITEUP_PATH.read_text(encoding="utf-8").replace(
        'value: "medium"',
        f'value: "{marker}"',
    )
    writeup_path = tmp_path / "invalid-writeup.md"
    writeup_path.write_text(content, encoding="utf-8")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "validate",
            str(writeup_path),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode != 0
    assert result.stdout == ""
    assert "Invalid severity value" in result.stderr
    assert marker not in result.stderr
    assert str(writeup_path) not in result.stderr


def test_cli_validate_handles_missing_path_without_echoing_it(tmp_path):
    missing_path = tmp_path / "SENSITIVE_PATH_MARKER.md"

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "validate",
            str(missing_path),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode != 0
    assert result.stdout == ""
    assert "Unable to read writeup" in result.stderr
    assert "SENSITIVE_PATH_MARKER" not in result.stderr


def test_cli_validate_rejects_malformed_and_oversized_files_safely(tmp_path):
    malformed_path = tmp_path / "malformed.md"
    malformed_path.write_text(
        '---\nvalue: "SENSITIVE_CONTENT_MARKER\n---\n',
        encoding="utf-8",
    )
    oversized_path = tmp_path / "oversized.md"
    oversized_path.write_bytes(b"x" * (MAX_WRITEUP_SIZE_BYTES + 1))

    for path, expected_error, unexpected_content in (
        (malformed_path, "Invalid YAML front matter", "SENSITIVE_CONTENT_MARKER"),
        (oversized_path, "maximum input size", None),
    ):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "tools.ai_osf",
                "validate",
                str(path),
            ],
            capture_output=True,
            text=True,
            cwd=PROJECT_ROOT,
        )

        assert result.returncode != 0
        assert result.stdout == ""
        assert expected_error in result.stderr
        if unexpected_content is not None:
            assert unexpected_content not in result.stderr


def test_cli_validate_rejects_non_file_path_without_echoing_it(tmp_path):
    directory_path = tmp_path / "SENSITIVE_DIRECTORY_MARKER"
    directory_path.mkdir()

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "validate",
            str(directory_path),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert result.returncode != 0
    assert "Unable to read writeup" in result.stderr
    assert "SENSITIVE_DIRECTORY_MARKER" not in result.stderr


def test_cli_validate_handles_read_errors_without_echoing_exception(
    monkeypatch, capsys, tmp_path
):
    def fail_read(_path):
        raise PermissionError("SENSITIVE_PATH_MARKER")

    monkeypatch.setattr(ai_osf, "validate_writeup", fail_read)

    assert ai_osf.main(["validate", str(tmp_path / "writeup.md")]) == 1
    captured = capsys.readouterr()

    assert captured.out == ""
    assert "Unable to read writeup" in captured.err
    assert "SENSITIVE_PATH_MARKER" not in captured.err
