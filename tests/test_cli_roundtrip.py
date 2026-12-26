"""Tests for file-based CLI roundtrip workflows."""

from __future__ import annotations

import io
import json

import pytest

from shieldprompt import cli


def _run_cli(monkeypatch, *argv):
    monkeypatch.setattr("sys.argv", ["shieldprompt", *argv])
    cli.main()


def test_file_mask_unmask_roundtrip_with_default_sidecar(tmp_path, monkeypatch, capsys):
    original = (
        "Name Alice\n"
        "Phone +1-415-555-1234\n"
        "Email alice@example.com\n"
        "API sk-abcdefghijklmnopqrstuvwxyz\n"
    )
    text_path = tmp_path / "secrets.txt"
    text_path.write_text(original)

    _run_cli(
        monkeypatch,
        "mask",
        "--file",
        str(text_path),
        "--entities",
        "EMAIL_ADDRESS",
        "PHONE_NUMBER",
        "API_KEY",
        "--in-place",
        "--no-ner",
    )

    masked = text_path.read_text()
    assert "[EMAIL_ADDRESS_1]" in masked
    assert "[PHONE_NUMBER_1]" in masked
    assert "[API_KEY_1]" in masked
    assert "alice@example.com" not in masked
    assert "+1-415-555-1234" not in masked

    vault_path = tmp_path / "secrets.txt.shieldprompt.vault.json"
    assert vault_path.exists()
    mappings = json.loads(vault_path.read_text())
    assert mappings["[EMAIL_ADDRESS_1]"] == "alice@example.com"

    _run_cli(monkeypatch, "map", "--file", str(text_path), "--json")
    out = capsys.readouterr().out
    printed = json.loads(out)
    assert printed["[PHONE_NUMBER_1]"] == "+1-415-555-1234"

    _run_cli(
        monkeypatch,
        "unmask",
        "--file",
        str(text_path),
        "--in-place",
    )
    restored = text_path.read_text()
    assert restored == original


def test_short_aliases_pii_and_retrace(tmp_path, monkeypatch):
    original = "Email alice@example.com and phone +1-415-555-1234"
    text_path = tmp_path / "secret.txt"
    text_path.write_text(original)

    _run_cli(
        monkeypatch,
        "pii",
        "--file",
        str(text_path),
        "--entities",
        "EMAIL_ADDRESS",
        "PHONE_NUMBER",
        "--in-place",
        "--no-ner",
    )
    masked = text_path.read_text()
    assert "[EMAIL_ADDRESS_1]" in masked
    assert "[PHONE_NUMBER_1]" in masked

    _run_cli(monkeypatch, "retrace", "--file", str(text_path), "--in-place")
    assert text_path.read_text() == original


def test_direct_entrypoint_commands(tmp_path, monkeypatch):
    original = "alice@example.com"
    text_path = tmp_path / "direct.txt"
    text_path.write_text(original)

    monkeypatch.setattr(
        "sys.argv",
        [
            "pii",
            "--file",
            str(text_path),
            "--entities",
            "EMAIL_ADDRESS",
            "--in-place",
            "--no-ner",
        ],
    )
    cli.pii_main()
    assert "[EMAIL_ADDRESS_1]" in text_path.read_text()

    monkeypatch.setattr("sys.argv", ["retrace", "--file", str(text_path), "--in-place"])
    cli.retrace_main()
    assert text_path.read_text() == original


def test_pii_entrypoint_tolerates_redundant_mask_subcommand(tmp_path, monkeypatch):
    """Users who type `pii mask ...` should not hit an arg-parse error."""
    text_path = tmp_path / "redundant.txt"
    text_path.write_text("alice@example.com")

    monkeypatch.setattr(
        "sys.argv",
        [
            "pii",
            "mask",
            "--file",
            str(text_path),
            "--entities",
            "EMAIL_ADDRESS",
            "--in-place",
            "--no-ner",
        ],
    )
    cli.pii_main()
    assert "[EMAIL_ADDRESS_1]" in text_path.read_text()

    monkeypatch.setattr(
        "sys.argv",
        ["retrace", "unmask", "--file", str(text_path), "--in-place"],
    )
    cli.retrace_main()
    assert text_path.read_text() == "alice@example.com"


def test_vault_file_permissions_are_owner_only(tmp_path, monkeypatch):
    import os
    import stat

    text_path = tmp_path / "perms.txt"
    text_path.write_text("alice@example.com")

    _run_cli(
        monkeypatch,
        "mask",
        "--file",
        str(text_path),
        "--entities",
        "EMAIL_ADDRESS",
        "--in-place",
        "--no-ner",
    )
    vault_path = tmp_path / "perms.txt.shieldprompt.vault.json"
    assert vault_path.exists()
    if os.name == "posix":
        mode = stat.S_IMODE(vault_path.stat().st_mode)
        assert mode == 0o600, f"expected 0o600, got {oct(mode)}"


@pytest.mark.parametrize(
    ("program", "entrypoint"),
    [("shieldprompt", cli.main), ("pii", cli.pii_main), ("retrace", cli.retrace_main)],
)
def test_version_flag(program, entrypoint, monkeypatch, capsys):
    from shieldprompt import __version__
    from shieldprompt.detector.ner_engine import NERDetector

    def unexpected_work(*args, **kwargs):
        pytest.fail("--version must not read input, load NER or connect to a network")

    monkeypatch.setattr("sys.argv", [program, "--version"])
    monkeypatch.setattr(cli, "_get_text", unexpected_work)
    monkeypatch.setattr(NERDetector, "_load", unexpected_work)
    monkeypatch.setattr("socket.socket.connect", unexpected_work)

    with pytest.raises(SystemExit) as exc:
        entrypoint()
    assert exc.value.code == 0
    output = capsys.readouterr()
    assert output.out == f"{program} {__version__}\n"
    assert output.err == ""


def test_inspect_json_omits_matched_values(monkeypatch, capsys):
    text = "Mail alice@example.com now"
    _run_cli(monkeypatch, "inspect", text, "--no-ner", "--json")
    out = capsys.readouterr().out
    assert "alice@example.com" not in out
    findings = json.loads(out)
    assert findings == [
        {"entity_type": "EMAIL_ADDRESS", "start": 5, "end": 22, "score": 1.0}
    ]


def test_inspect_json_with_nothing_to_find(monkeypatch, capsys):
    _run_cli(monkeypatch, "inspect", "nothing sensitive here", "--no-ner", "--json")
    assert json.loads(capsys.readouterr().out) == []


def _fake_detector(monkeypatch):
    """Report one email and one phone number the way the regex and spaCy detectors do together."""
    from shieldprompt.detector import hybrid
    from shieldprompt.detector.regex_engine import Detection
    from shieldprompt.entities import EntityType

    class FakeDetector:
        def __init__(self, **kwargs):
            pass

        def detect(self, text):
            return [
                Detection(EntityType.EMAIL_ADDRESS, "alice@example.com", 5, 22, 1.0),
                Detection(EntityType.EMAIL_ADDRESS, "alice@example.com", 5, 22, 1.0),
                Detection(EntityType.URL, "example.com", 11, 22, 0.5),
                Detection(EntityType.PHONE_NUMBER, "415-555-1234", 31, 43, 1.0),
                Detection(EntityType.PHONE_NUMBER, "415-555-1234", 31, 43, 0.4),
            ]

    monkeypatch.setattr(hybrid, "HybridDetector", FakeDetector)
    return "Mail alice@example.com or call 415-555-1234"


def test_inspect_lists_overlapping_finds_once(monkeypatch, capsys):
    _run_cli(monkeypatch, "inspect", _fake_detector(monkeypatch))
    lines = capsys.readouterr().out.splitlines()
    assert [line.split() for line in lines] == [
        ["EMAIL_ADDRESS", "'alice@example.com'", "(pos", "5-22,", "score=1.00)"],
        ["PHONE_NUMBER", "'415-555-1234'", "(pos", "31-43,", "score=1.00)"],
    ]


def test_inspect_json_lists_overlapping_finds_once(monkeypatch, capsys):
    _run_cli(monkeypatch, "inspect", _fake_detector(monkeypatch), "--json")
    assert json.loads(capsys.readouterr().out) == [
        {"entity_type": "EMAIL_ADDRESS", "start": 5, "end": 22, "score": 1.0},
        {"entity_type": "PHONE_NUMBER", "start": 31, "end": 43, "score": 1.0},
    ]


def test_inspect_keeps_separate_finds(monkeypatch, capsys):
    text = "Mail alice@example.com and bob@example.com"
    _run_cli(monkeypatch, "inspect", text, "--no-ner", "--json")
    findings = json.loads(capsys.readouterr().out)
    assert [(f["start"], f["end"]) for f in findings] == [(5, 22), (27, 42)]


def test_inspect_explicit_empty_text_ignores_piped_input(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("fiction@example.test"))
    _run_cli(monkeypatch, "inspect", "--no-ner", "--json", "")
    assert json.loads(capsys.readouterr().out) == []


def test_inspect_omitted_text_reads_piped_input(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("fiction@example.test"))
    _run_cli(monkeypatch, "inspect", "--no-ner", "--json")
    assert json.loads(capsys.readouterr().out) == [
        {"entity_type": "EMAIL_ADDRESS", "start": 0, "end": 20, "score": 1.0}
    ]
