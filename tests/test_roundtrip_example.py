"""Regression test for the synthetic round-trip example script."""

from __future__ import annotations

import runpy
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _extract_value(lines: list[str], label: str) -> str:
    matches = [line.partition(":")[2].strip() for line in lines if line.startswith(f"{label}:")]
    assert len(matches) == 1, f"Expected exactly one {label!r} line, found {len(matches)}"
    return matches[0]


def test_roundtrip_example_prints_expected_values(tmp_path, monkeypatch, capsys):
    script = REPO_ROOT / "examples" / "roundtrip.py"
    monkeypatch.chdir(tmp_path)

    runpy.run_path(str(script), run_name="__main__")

    lines = capsys.readouterr().out.splitlines()
    assert _extract_value(lines, "Masked prompt") == "Send the receipt to [EMAIL_ADDRESS_1]."
    assert _extract_value(lines, "Example reply") == "I'll send the receipt to [EMAIL_ADDRESS_1]."
    assert _extract_value(lines, "Restored") == "I'll send the receipt to alice@example.com."
    assert not list(tmp_path.iterdir())
