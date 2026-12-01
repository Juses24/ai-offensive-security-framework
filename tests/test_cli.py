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
    assert "[ERROR]" in result.stdout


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
    assert "[ERROR]" in result.stdout
    assert "Field 'title' cannot be empty" in result.stdout
