"""Tests for file-based CLI roundtrip workflows."""

from __future__ import annotations

import io
import json

import pytest

from shieldprompt import cli
from shieldprompt.entities import ALL_ENTITIES, DEFAULT_ENTITIES, NER_ENTITIES


def _run_cli(monkeypatch, *argv):
    monkeypatch.setattr("sys.argv", ["shieldprompt", *argv])
    cli.main()


@pytest.mark.parametrize("command", ["mask", "pii", "unmask", "retrace", "restore", "inspect"])
@pytest.mark.parametrize("text", ["argument-fixture@example.test", ""], ids=["text", "empty-text"])
def test_text_and_file_are_mutually_exclusive(tmp_path, monkeypatch, capsys, command, text):
    source = tmp_path / "file-input-fixture.txt"
    source.write_text("file-fixture@example.test")
    vault = tmp_path / "existing-vault.json"
    vault.write_text(json.dumps({"[EMAIL_ADDRESS_1]": "vault-fixture@example.test"}))
    new_vault = tmp_path / "new-vault.json"
    before = {path: path.read_bytes() for path in (source, vault)}

    if command in {"mask", "pii"}:
        extra = ["--no-ner", "--in-place", "--save-vault", str(new_vault)]
    elif command == "inspect":
        extra = ["--no-ner"]
    else:
        extra = ["--in-place", "--vault", str(vault)]

    def unexpected_work(*args, **kwargs):
        pytest.fail("ambiguous input must be rejected before reading or writing")

    monkeypatch.setattr(cli, "_get_text", unexpected_work)
    monkeypatch.setattr(cli, "_load_vault", unexpected_work)
    monkeypatch.setattr(cli, "_atomic_write", unexpected_work)

    with pytest.raises(SystemExit) as excinfo:
        _run_cli(monkeypatch, command, text, "--file", str(source), *extra)

    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    error = captured.err.splitlines()[-1]
    assert "text" in error and "--file" in error
    for value in (text, str(source), str(vault), str(new_vault),
                  "file-fixture@example.test", "vault-fixture@example.test"):
        if value:
            assert value not in captured.err
    assert {path: path.read_bytes() for path in before} == before
    assert set(tmp_path.iterdir()) == set(before)


@pytest.mark.parametrize("short_command", [False, True], ids=["unmask", "retrace"])
def test_unmask_help_explains_vault_selection(monkeypatch, capsys, short_command):
    with pytest.raises(SystemExit) as excinfo:
        if short_command:
            monkeypatch.setattr("sys.argv", ["retrace", "--help"])
            cli.retrace_main()
        else:
            _run_cli(monkeypatch, "unmask", "--help")
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    help_text = " ".join(captured.out.split())
    assert captured.err == ""
    assert "Overrides the default sidecar" in help_text
    assert "for --file reply.txt, reply.txt.shieldprompt.vault.json" in help_text
    assert "Required for text or piped stdin" in help_text


def test_entities_lists_mask_choices_without_input(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _run_cli(monkeypatch, "entities")
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["Entity", "Detector", "Default"]
    rows = [line.split() for line in lines[1:]]
    assert rows == [
        [entity.value, "NER" if entity in NER_ENTITIES else "regex",
         "yes" if entity in DEFAULT_ENTITIES else "no"]
        for entity in sorted(ALL_ENTITIES, key=lambda e: e.value)
    ]
    assert ["EMAIL_ADDRESS", "regex", "yes"] in rows
    assert ["PERSON", "NER", "yes"] in rows
    assert ["URL", "regex", "no"] in rows
    assert not list(tmp_path.iterdir())


def test_mask_invalid_entity_name_points_to_entities_command(monkeypatch, capsys):
    with pytest.raises(SystemExit) as excinfo:
        _run_cli(
            monkeypatch,
            "mask",
            "hi alice@example.com",
            "--entities",
            "EMAIL_ADDRESS",
            "EMAIL",
            "--no-ner",
        )
    captured = capsys.readouterr()
    assert excinfo.value.code == 1
    assert captured.out == ""
    assert "'EMAIL' is not a valid EntityType" in captured.err
    assert "shieldprompt entities" in captured.err
    assert "alice@example.com" not in captured.err


def test_mask_invalid_entity_leaves_piped_input_unread(monkeypatch, capsys):
    stream = io.StringIO("fiction@example.test\n")
    monkeypatch.setattr("sys.stdin", stream)

    with pytest.raises(SystemExit) as excinfo:
        _run_cli(monkeypatch, "mask", "--entities", "EMAIL_ADDRESS", "EMAIL", "--no-ner")

    captured = capsys.readouterr()
    assert excinfo.value.code == 1
    assert captured.out == ""
    assert "'EMAIL' is not a valid EntityType" in captured.err
    assert "shieldprompt entities" in captured.err
    assert stream.tell() == 0


def test_mask_valid_entity_consumes_and_masks_piped_input(monkeypatch, capsys):
    text = "Contact fiction@example.test today\n"
    stream = io.StringIO(text)
    monkeypatch.setattr("sys.stdin", stream)

    _run_cli(monkeypatch, "mask", "--entities", "EMAIL_ADDRESS", "--no-ner")

    assert stream.tell() == len(text)
    assert capsys.readouterr().out == "Contact [EMAIL_ADDRESS_1] today\n"


@pytest.mark.parametrize(
    ("contents", "error"),
    [
        (None, "vault.json"),
        ("{", "Expecting property name"),
        ("[]", "Vault mappings must be a dictionary"),
    ],
    ids=["missing", "malformed-json", "invalid-mappings"],
)
def test_unmask_invalid_vault_leaves_piped_input_unread(
    tmp_path, monkeypatch, capsys, contents, error
):
    vault_path = tmp_path / "vault.json"
    if contents is not None:
        vault_path.write_text(contents)
    stream = io.StringIO("[EMAIL_ADDRESS_1]\n")
    monkeypatch.setattr("sys.stdin", stream)

    with pytest.raises(SystemExit) as excinfo:
        _run_cli(monkeypatch, "unmask", "--vault", str(vault_path))

    captured = capsys.readouterr()
    assert excinfo.value.code == 1
    assert captured.out == ""
    assert captured.err.startswith("Error: ")
    assert error in captured.err
    assert stream.tell() == 0


def test_unmask_valid_vault_consumes_and_restores_piped_input(
    tmp_path, monkeypatch, capsys
):
    vault_path = tmp_path / "vault.json"
    vault_path.write_text(json.dumps({"[EMAIL_ADDRESS_1]": "alice@example.com"}))
    text = "[EMAIL_ADDRESS_1]\n"
    stream = io.StringIO(text)
    monkeypatch.setattr("sys.stdin", stream)

    _run_cli(monkeypatch, "unmask", "--vault", str(vault_path))

    captured = capsys.readouterr()
    assert stream.tell() == len(text)
    assert captured.out == "alice@example.com\n"
    assert captured.err == ""


def test_mask_valid_entity_name_still_masks(monkeypatch, capsys):
    _run_cli(
        monkeypatch,
        "mask",
        "hi alice@example.com",
        "--entities",
        "EMAIL_ADDRESS",
        "--no-ner",
    )
    assert capsys.readouterr().out == "hi [EMAIL_ADDRESS_1]\n"


@pytest.mark.parametrize(
    ("extra_args", "expected_stdout"),
    [
        ((), "https://example.org/demo and [EMAIL_ADDRESS_1]\n"),
        (("--entities", "URL"), "[URL_1] and alice@example.com\n"),
        (("--entities", "URL", "EMAIL_ADDRESS"), "[URL_1] and [EMAIL_ADDRESS_1]\n"),
    ],
)
def test_mask_url_and_email_entities_replace_defaults(
    monkeypatch, capsys, extra_args, expected_stdout
):
    text = "https://example.org/demo and alice@example.com"
    _run_cli(monkeypatch, "mask", text, "--no-ner", *extra_args)
    assert capsys.readouterr().out == expected_stdout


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


def test_inspect_json_uses_character_offsets_after_emoji(monkeypatch, capsys):
    text = "👋 alice@example.com or bob@example.com"
    _run_cli(monkeypatch, "inspect", text, "--no-ner", "--json")
    out = capsys.readouterr().out
    findings = json.loads(out)

    assert [f["entity_type"] for f in findings] == ["EMAIL_ADDRESS", "EMAIL_ADDRESS"]
    offsets = [(f["start"], f["end"]) for f in findings]
    assert offsets == [(2, 19), (23, 38)]

    emails = ["alice@example.com", "bob@example.com"]
    assert [text[start:end] for start, end in offsets] == emails
    for email in emails:
        assert email not in out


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


@pytest.mark.parametrize(
    ("suffix", "expected_suffix"),
    [("", "\n"), ("\n", "\n"), ("\n\n", "\n\n")],
)
def test_mask_and_unmask_avoid_extra_trailing_newline(
    tmp_path, monkeypatch, capsys, suffix, expected_suffix
):
    vault_path = tmp_path / "vault.json"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"To alice@example.com{suffix}"))
    _run_cli(monkeypatch, "mask", "--no-ner", "--save-vault", str(vault_path))
    masked_out = capsys.readouterr().out
    assert masked_out == f"To [EMAIL_ADDRESS_1]{expected_suffix}"

    monkeypatch.setattr("sys.stdin", io.StringIO(f"To [EMAIL_ADDRESS_1]{suffix}"))
    _run_cli(monkeypatch, "unmask", "--vault", str(vault_path))
    unmasked_out = capsys.readouterr().out
    assert unmasked_out == f"To alice@example.com{expected_suffix}"


@pytest.mark.parametrize("entrypoint", ["mask", "pii"])
@pytest.mark.parametrize("columns", [60, 80, 120])
def test_mask_help_explains_entity_selection_and_vault_privacy(
    monkeypatch, capsys, entrypoint, columns
):
    monkeypatch.setenv("COLUMNS", str(columns))
    with pytest.raises(SystemExit) as excinfo:
        if entrypoint == "pii":
            monkeypatch.setattr("sys.argv", ["pii", "--help"])
            cli.pii_main()
        else:
            _run_cli(monkeypatch, "mask", "--help")
    assert excinfo.value.code == 0
    raw_help = capsys.readouterr().out
    help_text = " ".join(raw_help.split())
    assert "replaces the default selection" in help_text
    assert "--entities URL EMAIL_ADDRESS" in help_text
    assert "shieldprompt entities" in help_text
    assert "Place the text before --entities or after a -- separator" in help_text
    assert (
        "shieldprompt mask --no-ner --entities EMAIL_ADDRESS -- 'Email alice@example.test'"
        in raw_help.splitlines()
    )
    assert "notes.txt.shieldprompt.vault.json" in help_text
    assert "--save-vault" in help_text
    assert "original values in plaintext" in help_text
    assert "keep it private" in help_text


@pytest.mark.parametrize("entrypoint", ["mask", "pii"])
def test_mask_entities_positional_text_before_option_or_after_separator(
    monkeypatch, capsys, entrypoint
):
    text = "Email alice@example.test"
    options = ["--no-ner", "--entities", "EMAIL_ADDRESS"]
    for args in ([text, *options], [*options, "--", text]):
        if entrypoint == "pii":
            monkeypatch.setattr("sys.argv", ["pii", *args])
            cli.pii_main()
        else:
            _run_cli(monkeypatch, "mask", *args)
        captured = capsys.readouterr()
        assert captured.out == "Email [EMAIL_ADDRESS_1]\n"
        assert captured.err == ""


def test_inspect_help_warns_default_output_includes_matched_values(monkeypatch, capsys):
    with pytest.raises(SystemExit) as excinfo:
        _run_cli(monkeypatch, "inspect", "--help")
    assert excinfo.value.code == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert "Default output includes matched values" in help_text
    assert "keep it private" in help_text
    assert "--json omits matched values" in help_text


def test_map_help_warns_output_includes_original_values(monkeypatch, capsys):
    with pytest.raises(SystemExit) as excinfo:
        _run_cli(monkeypatch, "map", "--help")
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    help_text = " ".join(captured.out.split())
    assert captured.err == ""
    assert "Overrides the default sidecar" in help_text
    assert "for --file reply.txt, reply.txt.shieldprompt.vault.json" in help_text
    assert "unless --vault is set" in help_text
    assert "Required when not using --file" in help_text
    assert "includes original values even with --json" in help_text
    assert "keep it private" in help_text


def test_two_file_roundtrip_with_explicit_vault(tmp_path, monkeypatch, capsys):
    src = tmp_path / "input.txt"
    reply = tmp_path / "response.txt"
    vault = tmp_path / "private.json"
    src.write_bytes(b"Ask alice@example.com")
    reply.write_bytes(b"Reply to [EMAIL_ADDRESS_1]")

    _run_cli(monkeypatch, "mask", "--file", str(src), "--no-ner", "--save-vault", str(vault))
    out, err = capsys.readouterr()
    assert out == "Ask [EMAIL_ADDRESS_1]\n"
    assert str(vault) in err
    vault_bytes = vault.read_bytes()

    _run_cli(monkeypatch, "unmask", "--file", str(reply), "--vault", str(vault))
    out, _ = capsys.readouterr()
    assert out == "Reply to alice@example.com\n"

    assert src.read_bytes() == b"Ask alice@example.com"
    assert reply.read_bytes() == b"Reply to [EMAIL_ADDRESS_1]"
    assert vault.read_bytes() == vault_bytes
    assert sorted(p.name for p in tmp_path.iterdir()) == ["input.txt", "private.json", "response.txt"]


def test_map_json_prefers_explicit_vault_over_sidecar(tmp_path, monkeypatch, capsys):
    reply = tmp_path / "reply.txt"
    sidecar = tmp_path / "reply.txt.shieldprompt.vault.json"
    chosen = tmp_path / "chosen.json"
    reply.write_bytes(b"[EMAIL_ADDRESS_1]")
    sidecar.write_bytes(b'{"[EMAIL_ADDRESS_1]": "first@example.test"}')
    chosen.write_bytes(b'{"[EMAIL_ADDRESS_1]": "second@example.test"}')
    before = {path: path.read_bytes() for path in (reply, sidecar, chosen)}

    _run_cli(monkeypatch, "map", "--json", "--file", str(reply))
    out, err = capsys.readouterr()
    assert json.loads(out) == {"[EMAIL_ADDRESS_1]": "first@example.test"}
    assert err == ""
    assert {path: path.read_bytes() for path in before} == before

    _run_cli(monkeypatch, "map", "--json", "--file", str(reply), "--vault", str(chosen))
    out, err = capsys.readouterr()
    assert json.loads(out) == {"[EMAIL_ADDRESS_1]": "second@example.test"}
    assert err == ""
    assert {path: path.read_bytes() for path in before} == before


@pytest.mark.parametrize("command", ["mask", "pii", "unmask", "retrace", "restore", "inspect", "map"])
@pytest.mark.parametrize("flag", ["--file", "-f"])
def test_empty_file_option_is_rejected_before_reading_stdin(monkeypatch, capsys, command, flag):
    stdin = io.StringIO("To alice@example.test\n")
    monkeypatch.setattr("sys.stdin", stdin)
    with pytest.raises(SystemExit) as excinfo:
        _run_cli(monkeypatch, command, flag, "")
    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--file/-f" in captured.err
    assert stdin.tell() == 0
