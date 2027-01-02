"""ShieldPrompt CLI — mask/unmask PII from the terminal.

Usage:
    shieldprompt mask "My email is alice@example.com"
    shieldprompt pii "My email is alice@example.com"
    echo "some text" | shieldprompt mask
    echo "some text" | pii
    shieldprompt unmask "[EMAIL_ADDRESS_1]" --vault vault.json
    retrace "[EMAIL_ADDRESS_1]" --vault vault.json
    shieldprompt mask --file input.txt --save-vault vault.json
    shieldprompt mask --file secrets.txt --in-place --no-ner
    shieldprompt unmask --file secrets.txt --in-place
    shieldprompt map --file secrets.txt
"""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
import sys
from pathlib import Path

from . import __version__
from .detector.presidio_engine import MissingModelError
from .entities import ALL_ENTITIES, DEFAULT_ENTITIES, NER_ENTITIES, EntityType
from .shield import Shield
from .vault import Vault


def _load_vault(path: str) -> Vault:
    """Load vault mappings from a JSON file."""
    data = json.loads(Path(path).read_text())
    return Vault.from_dict(data)


def _sync_directory(path: Path) -> None:
    """Make published directory entries durable before changing the source."""
    if os.name == "posix":
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _atomic_write(path: str, text: str, *, exclusive: bool = False) -> None:
    """Publish a complete private file; never expose partially written secrets."""
    p = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=".shieldprompt-", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            # Unlike replace(), link() fails atomically if any entry already exists,
            # including a symlink. Keep old recovery mappings at all costs.
            os.link(temporary, p)
        else:
            os.replace(temporary, p)
        _sync_directory(p.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _save_vault(vault: Vault, path: str) -> None:
    """Save a new owner-only vault without ever overwriting recovery mappings."""
    _atomic_write(path, json.dumps(vault.to_dict(), indent=2), exclusive=True)


def _validate_paths(file_path: str | None, vault_path: str, in_place: bool) -> None:
    if not file_path:
        return
    source, vault = Path(file_path), Path(vault_path)
    if source.resolve() == vault.resolve() or (
        source.exists() and vault.exists() and source.samefile(vault)
    ):
        raise ValueError("Source and vault must be different files")
    if in_place and (source.is_symlink() or not source.is_file()):
        raise ValueError("In-place operations require a regular, non-symlink source file")


def _default_vault_path(file_path: str) -> str:
    """Default sidecar vault path for a source file."""
    return f"{file_path}.shieldprompt.vault.json"


def _resolve_vault_path(file_path: str | None, explicit_path: str | None) -> str:
    """Resolve vault path from an explicit argument or a file sidecar."""
    if explicit_path:
        return explicit_path
    if file_path:
        return _default_vault_path(file_path)
    print("Error: provide --vault when not using --file", file=sys.stderr)
    sys.exit(1)


def _build_parser(prog: str = "shieldprompt") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Mask or unmask PII in text.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("entities", help="List names for mask --entities and their defaults")

    # --- mask ---
    mask_p = sub.add_parser(
        "mask",
        aliases=["pii"],
        help="Mask PII in text",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Example:\n"
            "shieldprompt mask --no-ner --entities EMAIL_ADDRESS -- 'Email alice@example.test'"
        ),
    )
    # Short entry points prepend their subcommand before parsing options.
    mask_p.add_argument("--version", action="version", version=f"{prog} {__version__}")
    mask_p.add_argument("text", nargs="?", help="Text to mask (or pipe via stdin)")
    mask_p.add_argument("--file", "-f", help="Read text from file")
    mask_p.add_argument(
        "--entities", "-e", nargs="+",
        help=(
            "Entity types to detect; replaces the default selection. "
            "To select both URL and email, use --entities URL EMAIL_ADDRESS. "
            "Run shieldprompt entities for available types. "
            "Place the text before --entities or after a -- separator."
        ),
    )
    mask_p.add_argument(
        "--save-vault",
        "-s",
        help="Choose a vault path. The vault contains original values in plaintext; keep it private.",
    )
    mask_p.add_argument(
        "--in-place",
        "-i",
        action="store_true",
        help=(
            "Overwrite the input with masked text. With --file notes.txt, the default "
            "vault is notes.txt.shieldprompt.vault.json. Use --save-vault to change it."
        ),
    )
    mask_p.add_argument("--no-ner", action="store_true", help="Disable NER model")
    mask_p.add_argument(
        "--spacy-model",
        default="en_core_web_sm",
        help="spaCy model for names, companies and places (default: en_core_web_sm)",
    )

    # --- unmask ---
    unmask_p = sub.add_parser(
        "unmask",
        aliases=["retrace", "restore"],
        help="Unmask tokens back to real values",
    )
    unmask_p.add_argument("--version", action="version", version=f"{prog} {__version__}")
    unmask_p.add_argument("text", nargs="?", help="Text to unmask (or pipe via stdin)")
    unmask_p.add_argument("--file", "-f", help="Read text from file")
    unmask_p.add_argument(
        "--vault", "-v",
        help="Path to vault JSON file. Overrides the default sidecar "
             "(for --file reply.txt, reply.txt.shieldprompt.vault.json). "
             "Required for text or piped stdin.",
    )
    unmask_p.add_argument(
        "--in-place",
        "-i",
        action="store_true",
        help="When used with --file, overwrite the file with unmasked text",
    )

    # --- inspect ---
    inspect_p = sub.add_parser(
        "inspect", help="Show what PII would be detected",
        description="Default output includes matched values; keep it private. "
                    "--json omits matched values.",
    )
    inspect_p.add_argument("text", nargs="?", help="Text to inspect (or stdin)")
    inspect_p.add_argument("--file", "-f", help="Read text from file")
    inspect_p.add_argument("--no-ner", action="store_true", help="Disable NER model")
    inspect_p.add_argument(
        "--json", action="store_true",
        help="Print detections as JSON (entity type, start, end, score; no matched values)",
    )
    inspect_p.add_argument(
        "--spacy-model",
        default="en_core_web_sm",
        help="spaCy model for names, companies and places (default: en_core_web_sm)",
    )

    # --- map ---
    map_p = sub.add_parser(
        "map",
        help=(
            "Show token->original mappings from a vault file "
            "(includes original values; keep private)"
        ),
    )
    map_p.add_argument(
        "--file", "-f",
        help=(
            "Original file path (for --file reply.txt, uses "
            "reply.txt.shieldprompt.vault.json unless --vault is set)"
        ),
    )
    map_p.add_argument(
        "--vault", "-v",
        help=(
            "Path to vault JSON file. Overrides the default sidecar "
            "(for --file reply.txt, reply.txt.shieldprompt.vault.json). "
            "Required when not using --file."
        ),
    )
    map_p.add_argument(
        "--json",
        action="store_true",
        help=(
            "Print mappings as JSON. Output includes original values "
            "even with --json; keep it private."
        ),
    )
    return parser


def main(argv: list[str] | None = None, prog: str = "shieldprompt") -> None:
    parser = _build_parser(prog=prog)
    args = parser.parse_args(argv)
    if getattr(args, "file", None) == "":
        parser.error("--file/-f must not be empty")
    command = {
        "pii": "mask",
        "retrace": "unmask",
        "restore": "unmask",
    }.get(args.command, args.command)

    if (
        command in {"mask", "unmask", "inspect"}
        and args.text is not None
        and args.file is not None
    ):
        parser.error("provide either text or --file, not both")

    try:
        if command == "entities":
            _cmd_entities()
        elif command == "mask":
            _cmd_mask(args)
        elif command == "unmask":
            _cmd_unmask(args)
        elif command == "inspect":
            _cmd_inspect(args)
        elif command == "map":
            _cmd_map(args)
    except MissingModelError as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


def _cmd_entities() -> None:
    print(f"{'Entity':<24} {'Detector':<10} Default")
    for entity in sorted(ALL_ENTITIES, key=lambda e: e.value):
        detector = "NER" if entity in NER_ENTITIES else "regex"
        enabled = "yes" if entity in DEFAULT_ENTITIES else "no"
        print(f"{entity.value:<24} {detector:<10} {enabled}")


def _get_text(args) -> str:
    """Get input text from args, file, or stdin."""
    if args.file:
        return Path(args.file).read_text()
    if args.text is not None:
        return args.text
    if not sys.stdin.isatty():
        return sys.stdin.read()
    print("Error: provide text as argument, --file, or pipe via stdin", file=sys.stderr)
    sys.exit(1)


def _write_stdout(text: str) -> None:
    """Write text to stdout, appending one newline only when missing."""
    print(text, end="" if text.endswith("\n") else "\n")


def _cmd_mask(args) -> None:
    if args.in_place and not args.file:
        print("Error: --in-place requires --file", file=sys.stderr)
        sys.exit(1)

    vault_path = args.save_vault or (
        _default_vault_path(args.file) if args.in_place else None
    )
    if vault_path:
        _validate_paths(args.file, vault_path, args.in_place)
        if os.path.lexists(vault_path):
            raise ValueError("Vault already exists; preserve it and choose a new vault path")
    try:
        entities = {EntityType(e) for e in args.entities} if args.entities else None
    except ValueError as exc:
        raise ValueError(
            f"{exc}. Run 'shieldprompt entities' to list the supported names."
        ) from exc
    text = _get_text(args)
    if args.in_place and re.search(r"\[[A-Z][A-Z_]*_\d+\]", text):
        raise ValueError("Refusing to mask token-containing text in-place; restore it first")
    vault = Vault()
    shield = Shield(
        entities=entities,
        use_ner=not args.no_ner,
        spacy_model=args.spacy_model,
        vault=vault,
    )
    masked = shield.mask(text)
    # A durable recovery vault must exist before replacing or emitting masked text.
    if vault_path:
        _save_vault(vault, vault_path)
    if args.in_place:
        _atomic_write(args.file, masked)
        print(f"Masked file in-place: {args.file}", file=sys.stderr)
    else:
        _write_stdout(masked)
    if vault_path:
        print(f"Vault saved to {vault_path}", file=sys.stderr)


def _cmd_unmask(args) -> None:
    if args.in_place and not args.file:
        print("Error: --in-place requires --file", file=sys.stderr)
        sys.exit(1)

    vault_path = _resolve_vault_path(args.file, args.vault)
    _validate_paths(args.file, vault_path, args.in_place)
    vault = _load_vault(vault_path)
    text = _get_text(args)
    unmasked = vault.restore_text(text)

    if args.in_place:
        _atomic_write(args.file, unmasked)
        print(f"Unmasked file in-place: {args.file}", file=sys.stderr)
    else:
        _write_stdout(unmasked)


def _cmd_inspect(args) -> None:
    text = _get_text(args)
    from .detector.hybrid import HybridDetector
    from .detector.regex_engine import merge_overlaps
    from .entities import REGEX_ENTITIES

    entities = REGEX_ENTITIES if args.no_ner else None
    detector = HybridDetector(entities=entities, spacy_model=args.spacy_model)
    detections = merge_overlaps(text, detector.detect(text))
    if args.json:
        print(json.dumps(
            [
                {"entity_type": d.entity_type, "start": d.start, "end": d.end, "score": d.score}
                for d in detections
            ],
            indent=2,
        ))
        return
    if not detections:
        print("No PII detected.")
        return
    for d in detections:
        # Python 3.11+ formats the enum member as "EntityType.X".
        entity_type = getattr(d.entity_type, "value", d.entity_type)
        print(f"  {entity_type:20s}  {d.value!r:30s}  (pos {d.start}-{d.end}, score={d.score:.2f})")


def _cmd_map(args) -> None:
    vault_path = _resolve_vault_path(args.file, args.vault)
    mappings = _load_vault(vault_path).mappings
    if args.json:
        print(json.dumps(mappings, indent=2))
        return
    if not mappings:
        print("No mappings found.")
        return
    for token, real in mappings.items():
        print(f"{token} -> {real}")


_MASK_ALIASES = {"mask", "pii"}
_UNMASK_ALIASES = {"unmask", "retrace", "restore"}


def pii_main() -> None:
    """Entry point for the short `pii` command."""
    args = sys.argv[1:]
    # Tolerate users who write `pii mask ...` — strip the redundant subcommand.
    if args and args[0] in _MASK_ALIASES:
        args = args[1:]
    main(argv=["mask", *args], prog="pii")


def retrace_main() -> None:
    """Entry point for the short `retrace` command."""
    args = sys.argv[1:]
    if args and args[0] in _UNMASK_ALIASES:
        args = args[1:]
    main(argv=["unmask", *args], prog="retrace")


if __name__ == "__main__":
    main()

