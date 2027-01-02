"""Tests for the Shield engine (end-to-end mask/unmask)."""

import importlib.util

import pytest

from shieldprompt import Shield, Vault
from shieldprompt.entities import EntityType


def _shield(**kwargs):
    """Create a Shield with a fresh vault to avoid cross-test leakage."""
    return Shield(vault=Vault(), **kwargs)


def test_mask_email():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    text = "Send to alice@example.com please."
    masked = shield.mask(text)
    assert "alice@example.com" not in masked
    assert "[EMAIL_ADDRESS_1]" in masked


def test_unmask_restores():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    text = "Send to alice@example.com please."
    masked = shield.mask(text)
    unmasked = shield.unmask(masked)
    assert unmasked == text


def test_unmask_keeps_unknown_email_placeholder():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    assert shield.mask("alice@example.com") == "[EMAIL_ADDRESS_1]"
    reply = "To [EMAIL_ADDRESS_1], cc [EMAIL_ADDRESS_99]."
    assert shield.unmask(reply) == "To alice@example.com, cc [EMAIL_ADDRESS_99]."


def test_roundtrip_multiple():
    shield = _shield(
        entities={EntityType.EMAIL_ADDRESS, EntityType.PHONE_NUMBER, EntityType.SSN},
        use_ner=False,
    )
    text = "Email: bob@test.com, Phone: (555) 123-4567, SSN: 123-45-6789"
    masked = shield.mask(text)
    assert "bob@test.com" not in masked
    assert "(555) 123-4567" not in masked
    assert "123-45-6789" not in masked

    unmasked = shield.unmask(masked)
    assert unmasked == text


def test_mask_and_track():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    text = "Contact alice@test.com"
    masked, mappings = shield.mask_and_track(text)
    assert "[EMAIL_ADDRESS_1]" in mappings
    assert mappings["[EMAIL_ADDRESS_1]"] == "alice@test.com"


def test_mask_and_track_returns_independent_snapshot():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    first, snapshot = shield.mask_and_track("alice@example.com")
    second = shield.mask("bob@example.com")

    assert sorted(snapshot) == ["[EMAIL_ADDRESS_1]"]
    assert snapshot["[EMAIL_ADDRESS_1]"] == "alice@example.com"

    snapshot.clear()
    assert shield.unmask(f"{second} then {first}") == "bob@example.com then alice@example.com"


def test_no_pii_passthrough():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    text = "The weather is nice today."
    masked = shield.mask(text)
    assert masked == text


def test_clear_vault():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    shield.mask("Email: a@b.com")
    shield.clear()
    assert shield.vault.mappings == {}


def test_idempotent_masking():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    text = "Email a@b.com and a@b.com again."
    masked = shield.mask(text)
    assert masked.count("[EMAIL_ADDRESS_1]") == 2


def test_ip_and_url():
    shield = _shield(
        entities={EntityType.IP_ADDRESS, EntityType.URL}, use_ner=False
    )
    text = "Server at 192.168.1.1, docs at https://docs.example.com/api"
    masked = shield.mask(text)
    assert "192.168.1.1" not in masked
    assert "https://docs.example.com/api" not in masked
    unmasked = shield.unmask(masked)
    assert unmasked == text


@pytest.mark.skipif(
    importlib.util.find_spec("en_core_web_sm") is None,
    reason="needs python -m spacy download en_core_web_sm",
)
def test_names_with_the_real_model():
    shield = _shield()
    text = "Alice Johnson works at Microsoft in Seattle."
    masked = shield.mask(text)
    assert masked == "[PERSON_1] works at [ORGANIZATION_1] in [LOCATION_1]."
    assert shield.unmask(masked) == text


@pytest.mark.parametrize("host", ["localhost:5432", "db.example.com:5432"])
def test_database_password_is_masked_and_the_host_stays(host):
    shield = _shield(use_ner=False)
    text = f"could not connect to postgres://app:s3cretPass@{host}/app, ask ann@example.com"
    masked = shield.mask(text)
    assert masked == (
        f"could not connect to postgres://[URL_CREDENTIALS_1]@{host}/app, ask [EMAIL_ADDRESS_1]"
    )
    assert shield.unmask(masked) == text


@pytest.mark.parametrize("text, expected", [
    ("postgres://app:abc'def@db/app", "postgres://[URL_CREDENTIALS_1]@db/app"),
    ("demo+://app:secret@db/x", "demo+://[URL_CREDENTIALS_1]@db/x"),
    ("postgres://app':'pass@localhost/app", "postgres://[URL_CREDENTIALS_1]@localhost/app"),
    ("http://localhost:3000|ann@example.org", "http://localhost:3000|[EMAIL_ADDRESS_1]"),
    (
        "postgres://app:secret@db,ann@example.com",
        "postgres://[URL_CREDENTIALS_1]@db,[EMAIL_ADDRESS_1]",
    ),
    (
        "postgres://app:secret@db.example.com,ann@example.com",
        "postgres://[URL_CREDENTIALS_1]@db.example.com,[EMAIL_ADDRESS_1]",
    ),
])
def test_url_credentials_roundtrip(text, expected):
    shield = _shield(use_ner=False)
    masked = shield.mask(text)
    assert masked == expected
    assert shield.unmask(masked) == text


@pytest.mark.parametrize("slash", ["/", r"\/", r"\\/"])
@pytest.mark.parametrize("url", [
    "https://hooks.slack" + ".com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "https://hooks.slack-gov" + ".com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "https://hooks.slack" + ".com:443/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "https://discord" + ".com:443/api/webhooks/123456789012345678/aB3-dE5_fG7hJ9kL1m",
    "https://discord" + ".com/api/webhooks/123456789012345678/aB3-dE5_fG7hJ9kL1m",
])
def test_webhook_roundtrip_by_default(url, slash):
    shield = _shield(use_ner=False)
    text = '{"webhook": "' + url.replace("/", slash) + '"}'
    masked = shield.mask(text)
    assert masked == '{"webhook": "[API_KEY_1]"}'
    assert shield.unmask(masked) == text


def test_jwt_is_masked_by_default():
    shield = _shield(use_ner=False)
    text = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.c2ln"
    masked = shield.mask(text)
    assert masked == "Authorization: Bearer [JWT_1]"


def test_cpf_is_masked_by_default():
    shield = _shield(use_ner=False)
    text = "CPF 529.982.247-25"
    masked = shield.mask(text)
    assert masked == "CPF [CPF_1]"
    assert shield.unmask(masked) == text


def test_private_key_block_roundtrip_keeps_line_breaks():
    shield = _shield(use_ner=False)
    block = "-----BEGIN RSA PRIVATE KEY-----\nZmFrZWZha2U=\nZmFrZQ==\n-----END RSA PRIVATE KEY-----"
    text = f"key:\n{block}\nthanks"
    masked = shield.mask(text)
    assert "ZmFrZWZha2U=" not in masked
    assert "[PRIVATE_KEY_1]" in masked
    assert shield.unmask(masked) == text


def test_spacy_model_reaches_detector(monkeypatch):
    seen = {}

    class FakeDetector:
        def __init__(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr("shieldprompt.shield.HybridDetector", FakeDetector)
    Shield(vault=Vault(), spacy_model="en_core_web_md")
    assert seen["spacy_model"] == "en_core_web_md"


def test_spacy_model_defaults_to_small(monkeypatch):
    seen = {}

    class FakeDetector:
        def __init__(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr("shieldprompt.shield.HybridDetector", FakeDetector)
    Shield(vault=Vault())
    assert seen["spacy_model"] == "en_core_web_sm"


def test_cli_spacy_model_reaches_shield(monkeypatch, capsys):
    from shieldprompt import cli

    seen = {}

    class FakeShield:
        def __init__(self, **kwargs):
            seen.update(kwargs)

        def mask(self, text):
            return text

    monkeypatch.setattr(cli, "Shield", FakeShield)
    cli.main(["mask", "hello", "--spacy-model", "en_core_web_md"])
    assert seen["spacy_model"] == "en_core_web_md"


def test_cli_spacy_model_reaches_inspect(monkeypatch, capsys):
    from shieldprompt import cli
    from shieldprompt.detector import hybrid

    seen = {}

    class FakeDetector:
        def __init__(self, **kwargs):
            seen.update(kwargs)

        def detect(self, text):
            return []

    monkeypatch.setattr(hybrid, "HybridDetector", FakeDetector)
    cli.main(["inspect", "hello", "--spacy-model", "en_core_web_md"])
    assert seen["spacy_model"] == "en_core_web_md"


def test_placeholders_are_numbered_in_reading_order():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    text = "ann@example.com wrote to bob@example.com, then ann@example.com wrote to cy@example.com"
    masked = shield.mask(text)
    assert masked == (
        "[EMAIL_ADDRESS_1] wrote to [EMAIL_ADDRESS_2], "
        "then [EMAIL_ADDRESS_1] wrote to [EMAIL_ADDRESS_3]"
    )
    assert shield.unmask(masked) == text


def test_mask_keeps_the_text_around_the_first_and_last_find():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    for text in ("a@example.com", "a@example.com b@example.com", "to a@example.com\n"):
        masked = shield.mask(text)
        assert "@" not in masked
        assert shield.unmask(masked) == text


def test_unmask_reordered_and_repeated_email_placeholders():
    shield = _shield(entities={EntityType.EMAIL_ADDRESS}, use_ner=False)
    masked = shield.mask("From alice@example.com to bob@example.com, cc alice@example.com")
    assert masked == "From [EMAIL_ADDRESS_1] to [EMAIL_ADDRESS_2], cc [EMAIL_ADDRESS_1]"

    reply = "Copy [EMAIL_ADDRESS_2], then [EMAIL_ADDRESS_1] and [EMAIL_ADDRESS_2] again."
    assert shield.unmask(reply) == (
        "Copy bob@example.com, then alice@example.com and bob@example.com again."
    )
