import subprocess
import sys
from pathlib import Path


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
    missing_path = PROJECT_ROOT / "nonexistent-writeup.md"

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
