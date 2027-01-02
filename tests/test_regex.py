"""Tests for the regex detection engine."""

import base64
import json
import time

import pytest

from shieldprompt.detector.regex_engine import RegexDetector
from shieldprompt.entities import DEFAULT_ENTITIES, REGEX_ENTITIES, EntityType


def test_email_detection():
    detector = RegexDetector(entities={EntityType.EMAIL_ADDRESS})
    text = "Contact me at john.doe@company.com for details."
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.EMAIL_ADDRESS
    assert dets[0].value == "john.doe@company.com"


def test_email_with_a_long_name():
    detector = RegexDetector(entities={EntityType.EMAIL_ADDRESS})
    email = "a" * 200 + "@example.com"
    assert [d.value for d in detector.detect(f"to {email} now")] == [email]


def test_email_search_stays_fast_on_long_dotted_text():
    # Without the limit this takes 10 to 25 seconds, depending on the Python version.
    detector = RegexDetector(entities={EntityType.EMAIL_ADDRESS})
    start = time.perf_counter()
    assert detector.detect("a." * 50_000) == []
    assert time.perf_counter() - start < 5


def test_phone_detection():
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    text = "Call me at (555) 123-4567 or +1 555.987.6543"
    dets = detector.detect(text)
    assert len(dets) == 2


@pytest.mark.parametrize(
    "number",
    [
        "+44 20 7946 0958",
        "+91 98765 43210",
        "+49-30-901820",
        "+81.3.1234.5678",
        "+61 (2) 9876 5432",
        "+33 (0)1 23 45 67 89",
        "+690 3101",
        "+7 912 345-67-89",
        "+44 20 7946\n0958",
        "+44\r\n20 7946 0958",
        "+994 12 312 34\n56",
        "+7 912 345-67-\n89",
        "+33 1. 23.\n45. 67. 89",
        "+44    20 7946 0958",
        "+٩٧١ ٥٠ ١٢٣ ٤٥٦٧",
    ],
)
def test_international_phone_detection(number):
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    dets = detector.detect(f"call {number} today")
    assert [d.value for d in dets] == [number]


@pytest.mark.parametrize("before", ["T", "+", "tel:", "wa.me/"])
def test_international_phone_stuck_to_other_text(before):
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    assert [d.value for d in detector.detect(f"{before}+44 20 7946 0958")] == ["+44 20 7946 0958"]


@pytest.mark.parametrize(
    "text",
    [
        "order 44 20 7946 0958 shipped",
        "version +1.2 released",
        "net +12 34 points",
        "+44207946095812345678",
        "offset +3.14159265",
        "+2024-10-12 fixed the header",
    ],
)
def test_international_phone_ignores_non_phones(text):
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    assert detector.detect(text) == []


def test_international_phone_followed_by_other_numbers():
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    dets = detector.detect("call +91 98765 43210 2024 or +44 20 7946 0958 1234 5678")
    assert [d.value for d in dets] == ["+91 98765 43210", "+44 20 7946 0958"]


def test_international_phone_leaves_the_next_line_alone():
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    dets = detector.detect("1. +683 4000\n2. +91 98765 43210\n3. +33 1 23 45 67 89\n1002,Bob")
    assert [d.value for d in dets] == ["+683 4000", "+91 98765 43210", "+33 1 23 45 67 89"]


def test_credit_card_detection():
    detector = RegexDetector(entities={EntityType.CREDIT_CARD})
    # Valid Luhn number
    text = "My card is 4111 1111 1111 1111"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.CREDIT_CARD


def test_credit_card_invalid_luhn():
    detector = RegexDetector(entities={EntityType.CREDIT_CARD})
    text = "Not a card: 1234 5678 9012 3456"
    dets = detector.detect(text)
    assert len(dets) == 0


def test_ssn_detection():
    detector = RegexDetector(entities={EntityType.SSN})
    text = "SSN: 123-45-6789"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].value == "123-45-6789"


def test_ip_detection():
    detector = RegexDetector(entities={EntityType.IP_ADDRESS})
    text = "Server at 192.168.1.100 and 10.0.0.1"
    dets = detector.detect(text)
    assert len(dets) == 2


def _fake_jwt(header: dict) -> str:
    def b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{b64(header)}.{b64({'sub': 'user-1'})}.c2lnbmF0dXJl"


def test_jwt_detection():
    detector = RegexDetector(entities={EntityType.JWT})
    token = _fake_jwt({"alg": "HS256", "typ": "JWT"})
    text = f'curl -H "Authorization: Bearer {token}" https://example.com'
    dets = detector.detect(text)
    assert [d.value for d in dets] == [token]


def test_jwt_without_a_signature():
    detector = RegexDetector(entities={EntityType.JWT})
    token = _fake_jwt({"alg": "none"}).rsplit(".", 1)[0] + "."
    assert [d.value for d in detector.detect(f"token={token}")] == [token]


def test_jwt_with_spaces_in_the_header():
    detector = RegexDetector(entities={EntityType.JWT})
    for header in (b'{ "alg": "HS256" }', b'{\n  "alg": "HS256"\n}'):
        token = base64.urlsafe_b64encode(header).rstrip(b"=").decode() + ".e30.c2ln"
        assert [d.value for d in detector.detect(f"token={token}")] == [token], header


def test_jwt_validator_rejects_lookalikes():
    detector = RegexDetector(entities={EntityType.JWT})
    no_alg = _fake_jwt({"typ": "JWT"})
    not_json = "eyJub3Rqc29u.eyJzdWIiOiJ4In0.c2ln"
    nested = base64.urlsafe_b64encode(b'{"a":' * 99_999).decode() + ".a.b"
    two_parts = "eyJhbGciOiJIUzI1NiJ9.onlytwo"
    shortened = "eyJhbGciOiJIUzI1NiJ9..."
    for text in (no_alg, not_json, nested, two_parts, shortened, "version 1.2.3"):
        assert detector.detect(text) == [], text[:80]


def test_ipv6_detection():
    detector = RegexDetector(entities={EntityType.IP_ADDRESS})
    text = "host 2001:db8::8a2e:370:7334 and [2001:db8::1]:8080 and 2001:db8:0:0:0:0:0:2."
    values = [d.value for d in detector.detect(text)]
    assert values == ["2001:db8::8a2e:370:7334", "2001:db8::1", "2001:db8:0:0:0:0:0:2"]


def test_ipv6_less_common_forms():
    detector = RegexDetector(entities={EntityType.IP_ADDRESS})
    for ip in (
        "::ffff:c000:201",
        "64:ff9b::c000:201",
        "5f00::1234",
        "2001:db8:1:2:3:4:5::",
        "2001:db8:1:2:3:4:192.0.2.1",
    ):
        assert ip in [d.value for d in detector.detect(f"from {ip} today")], ip


def test_ipv6_ignores_lookalikes():
    detector = RegexDetector(entities={EntityType.IP_ADDRESS})
    for text in (
        "Meeting at 12:30:45 today",
        "MAC 00:1A:2B:3C:4D:5E",
        "use std::vector<int>",
        "label :: separator",
        "ratio 1:2:3",
        "nums[::2] and s[1::2]",
        "A::B or cafe::bad",
    ):
        assert detector.detect(text) == [], text


@pytest.mark.parametrize("kind", ["RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY"])
def test_private_key_block_is_detected(kind):
    detector = RegexDetector(entities={EntityType.PRIVATE_KEY})
    block = f"-----BEGIN {kind}-----\nZmFrZWZha2VmYWtl\nZmFrZWZha2U=\n-----END {kind}-----"
    dets = detector.detect(f"before\n{block}\nafter")
    assert [d.value for d in dets] == [block]


def test_private_key_header_without_an_end():
    detector = RegexDetector(entities={EntityType.PRIVATE_KEY})
    block = "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----"
    text = f"-----BEGIN PRIVATE KEY-----\nWhat goes here? Mine starts like this:\n{block}"
    assert [d.value for d in detector.detect(text)] == [block]


def test_public_key_and_certificate_are_left_alone():
    detector = RegexDetector(entities={EntityType.PRIVATE_KEY})
    for kind in ("PUBLIC KEY", "CERTIFICATE", "RSA PUBLIC KEY"):
        text = f"-----BEGIN {kind}-----\nZmFrZQ==\n-----END {kind}-----"
        assert detector.detect(text) == [], kind


@pytest.mark.parametrize(
    "text",
    [
        "Send it to 0x52908400098527886E0F7030069857D2E4169EE7",
        "ab4155551234cd",
    ],
)
def test_phone_not_matched_inside_identifiers(text):
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    assert detector.detect(text) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("+1 (415) 555-1234", "+1 (415) 555-1234"),
        ("tel:4155551234", "4155551234"),
        ("415.555.1234", "415.555.1234"),
        ("415-555-1234x12", "415-555-1234"),
        ("Phone415-555-1234Email", "415-555-1234"),
        ("Tel4155551234Now", "4155551234"),
        ("Mobile९८७६५४३२१०Email", "९८७६५४३२१०"),
    ],
)
def test_phone_still_matched_next_to_letters(text, expected):
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    assert [d.value for d in detector.detect(text)] == [expected]


def test_url_detection():
    detector = RegexDetector(entities={EntityType.URL})
    text = "Visit https://example.com/path?q=1 for more."
    dets = detector.detect(text)
    assert len(dets) == 1


@pytest.mark.parametrize(
    "url, credentials",
    [
        ("postgres://app:s3cretPass@localhost:5432/app", "app:s3cretPass"),
        ("postgresql://app:s3cretPass@db:5432/app", "app:s3cretPass"),
        ("postgresql+asyncpg://app:s3cretPass@db/app", "app:s3cretPass"),
        ("redis://:hunter2@redis:6379/0", ":hunter2"),
        ("mongodb://app:s3cretPass@one.example.com,two.example.com/db", "app:s3cretPass"),
        ("https://user:s3cretPass@example.com/x", "user:s3cretPass"),
        # An @ or a colon that should have been escaped still belongs to the password.
        ("mysql://app:p@ss:word@localhost/app", "app:p@ss:word"),
        ("postgres://app:s3cretPass@[::1]:5432/app", "app:s3cretPass"),
        # An apostrophe is valid in a user name and in a password.
        ("postgres://app:abc'def@db/app", "app:abc'def"),
        ("postgres://o'neil:s3cretPass@db/app", "o'neil:s3cretPass"),
        ("postgres://app':1234'@db/app", "app':1234'"),
        ("postgres://app':'s3cretPass@localhost/app", "app':'s3cretPass"),
        # A scheme can end in +, - or a dot.
        ("demo+://app:s3cretPass@db/x", "app:s3cretPass"),
        ("demo-://app:s3cretPass@db/x", "app:s3cretPass"),
        ("demo.://app:s3cretPass@db/x", "app:s3cretPass"),
        # An email address right after the URL doesn't belong to the password.
        ("postgres://app:s3cretPass@db,ann@example.com", "app:s3cretPass"),
        ("postgres://app:s3cretPass@db:5432;ann@example.com", "app:s3cretPass"),
        ("postgres://app:s3cretPass@[::1]:5432|ann@example.com", "app:s3cretPass"),
        ("postgres://app:p@ss@db,ann@example.com,bob@example.com", "app:p@ss"),
        ("mongodb://app:s3cretPass@one:27017,two:27017,ann@example.com", "app:s3cretPass"),
        ("'postgres://app:s3cretPass@db',ann@example.com", "app:s3cretPass"),
        ("('postgres://app:s3cretPass@db'),('ann@example.com')", "app:s3cretPass"),
        ("{'url':'postgres://app:s3cretPass@db','mail':'ann@example.com'}", "app:s3cretPass"),
        ("postgres://app:s3cretPass@db:5432|INFO|user=ann@example.com", "app:s3cretPass"),
        # Not an email address, so all of it is still the password.
        ("postgres://app:p@ss,word@localhost/app", "app:p@ss,word"),
    ],
)
def test_url_credentials_detection(url, credentials):
    detector = RegexDetector(entities={EntityType.URL_CREDENTIALS})
    dets = detector.detect(f'DATABASE_URL="{url}" # main')
    assert [d.value for d in dets] == [credentials]


@pytest.mark.parametrize(
    "text",
    [
        "http://localhost:3000",
        "https://user@host/x",
        "https://example.com:8080/a@b",
        "https://example.com:8080?to=a@b",
        "https://example.com:8080#a@b",
        "see http://localhost:3000 or mail me@example.com",
        '{"url": "http://localhost:3000","mail":"me@example.com"}',
        "{'url': 'http://localhost:3000','mail':'me@example.com'}",
        "['http://localhost','x:y','me@example.com']",
        "{url:'http://localhost:3000',mail:'me@example.com'}",
        "{'text':'see http://localhost:3000','mail':'me@example.com'}",
        # Delimited logs: the port and the next address are not a password.
        "http://localhost:3000|me@example.com",
        "http://localhost:3000,me@example.com",
        "http://[::1]:3000;me@example.com",
        "http://localhost:3000|INFO|user=me@example.com",
        "http://example.com|user:me@example.com",
        "http://[::1]:8080/a@b",
        "ratio 3:4 @home",
    ],
)
def test_url_without_a_password_has_no_credentials(text):
    assert RegexDetector(entities={EntityType.URL_CREDENTIALS}).detect(text) == []


def test_aws_key_detection():
    detector = RegexDetector(entities={EntityType.AWS_KEY})
    text = "Key: AKIAIOSFODNN7EXAMPLE"
    dets = detector.detect(text)
    assert len(dets) == 1


def test_api_key_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    text = "Token: sk-abcdefghijklmnopqrstuvwxyz"
    dets = detector.detect(text)
    assert len(dets) == 1


# Fake keys below are built by concatenation so secret scanners do not
# flag the test fixtures as real credentials.
def test_stripe_key_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    for key in (
        "sk_" + "live_51H7exampleFakeKey1234567890abcd",
        "rk_" + "live_51H7exampleFakeKey1234567890abcd",
        "sk_" + "test_51H7exampleFakeKey1234567890abcd",
    ):
        dets = detector.detect(f"Key: {key}")
        assert len(dets) == 1
        assert dets[0].value == key


def test_slack_token_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    for key in (
        "xox" + "b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
        "xox" + "p-123456789012-123456789012-1234567890123-abcdef0123456789abcdef0123456789",
        "xox" + "a-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
        "xox" + "s-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
        "xapp" + "-1-A0123456789-1234567890123-abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    ):
        dets = detector.detect(f"Token: {key}")
        assert len(dets) == 1
        assert dets[0].value == key


def test_google_api_key_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    key = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
    dets = detector.detect(f"Key: {key}")
    assert len(dets) == 1
    assert dets[0].value == key


def test_hugging_face_token_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    key = "hf_" + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"
    dets = detector.detect(f"Token: {key}")
    assert len(dets) == 1
    assert dets[0].value == key


def test_gitlab_token_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    for key in (
        "glpat" + "-aB3_aB3_aB3_aB3_aB3_",
        "gldt" + "-aB3_aB3_aB3_aB3_aB3_",
        "glrt" + "-aB3_aB3_aB3_aB3_aB3_",
        "glptt" + "-aB3_aB3_aB3_aB3_aB3_",
    ):
        dets = detector.detect(f"Token: {key}")
        assert [d.value for d in dets] == [key]


def test_npm_token_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    key = "npm_" + "aB3" * 12
    dets = detector.detect(f"//registry.npmjs.org/:_authToken={key}")
    assert [d.value for d in dets] == [key]


def test_npm_environment_names_not_detected():
    detector = RegexDetector(entities={EntityType.API_KEY})
    text = "npm_config_registry=https://registry.npmjs.org npm_lifecycle_event=install"
    assert detector.detect(text) == []


def test_webhook_url_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    slack = "https://hooks.slack" + ".com"
    discord = "https://discord" + ".com/api"
    for url in (
        slack + "/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
        slack + "/workflows/T00000000/A00000000/123456789/XXXXXXXXXXXXXXXXXXXXXXXX",
        slack + "/triggers/T00000000/1234567890/abcdef0123456789",
        discord + "/webhooks/1234567890/aB3-dE5_fG7hJ9kL1m",
        discord + "/v10/webhooks/1234567890/aB3-dE5_fG7hJ9kL1m",
        "https://canary.discordapp" + ".com/api/webhooks/1234567890/aB3-dE5_fG7hJ9kL1m",
    ):
        for text in (f"Post to {url}.", f'curl "{url}?wait=true"'):
            assert [d.value for d in detector.detect(text)] == [url]


def test_ordinary_slack_and_discord_links_stay():
    detector = RegexDetector(entities={EntityType.API_KEY})
    for url in (
        "https://slack.com/help",
        "https://api.slack.com/messaging/webhooks",
        "https://discord.com/channels/1/2",
        "https://discord.com/developers/docs/resources/webhook",
    ):
        assert detector.detect(url) == []


def test_short_key_lookalikes_not_detected():
    detector = RegexDetector(entities={EntityType.API_KEY})
    text = "sk_live_short xoxb-short xapp-short AIzaTooShort hf_short glpat-short npm_short"
    assert detector.detect(text) == []


def test_no_false_positives_on_clean_text():
    detector = RegexDetector()
    text = "The weather is nice today."
    dets = detector.detect(text)
    assert len(dets) == 0


def test_multiple_entities():
    detector = RegexDetector()
    text = "Email alice@test.com, IP 10.0.0.1, SSN 123-45-6789"
    dets = detector.detect(text)
    types = {d.entity_type for d in dets}
    assert EntityType.EMAIL_ADDRESS in types
    assert EntityType.IP_ADDRESS in types
    assert EntityType.SSN in types


def test_entity_filtering():
    detector = RegexDetector(entities={EntityType.EMAIL_ADDRESS})
    text = "Email alice@test.com, IP 10.0.0.1"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.EMAIL_ADDRESS


def test_pan_detection():
    detector = RegexDetector(entities={EntityType.PAN})
    text = "PAN: ABCDE1234F"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.PAN
    assert dets[0].value == "ABCDE1234F"


def test_pan_no_match_on_short_or_lowercase():
    detector = RegexDetector(entities={EntityType.PAN})
    assert len(detector.detect("Code ABCD1234F here")) == 0
    assert len(detector.detect("Code abcde1234f here")) == 0


def test_aadhaar_detection():
    detector = RegexDetector(entities={EntityType.AADHAAR})
    # Synthetic number with a valid Verhoeff check digit.
    text = "Aadhaar: 2345 6789 0124"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.AADHAAR
    assert dets[0].value == "2345 6789 0124"


def test_aadhaar_detection_without_separators():
    detector = RegexDetector(entities={EntityType.AADHAAR})
    dets = detector.detect("Aadhaar: 234567890124")
    assert len(dets) == 1
    assert dets[0].value == "234567890124"


def test_aadhaar_invalid_check_digit():
    detector = RegexDetector(entities={EntityType.AADHAAR})
    # Same digits with the check digit changed: not a valid Aadhaar.
    assert len(detector.detect("Number: 2345 6789 0123")) == 0
    assert len(detector.detect("Number: 234567890123")) == 0


def test_gstin_detection():
    detector = RegexDetector(entities={EntityType.GSTIN})
    # Made-up GSTIN with a valid check character.
    dets = detector.detect("GSTIN: 27AAPFU0939F1ZV")
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.GSTIN
    assert dets[0].value == "27AAPFU0939F1ZV"


def test_gstin_invalid_check_character():
    detector = RegexDetector(entities={EntityType.GSTIN})
    assert len(detector.detect("GSTIN: 27AAPFU0939F1ZX")) == 0
    # The character before the Z must not be 0.
    assert len(detector.detect("GSTIN: 27AAPFU0939F0ZV")) == 0


def test_gstin_registered_and_filterable():
    assert EntityType.GSTIN in REGEX_ENTITIES
    assert EntityType.GSTIN in DEFAULT_ENTITIES

    text = "PAN AAPFU0939F, GSTIN 27AAPFU0939F1ZV"
    detector = RegexDetector(entities={EntityType.PAN, EntityType.GSTIN})
    dets = detector.detect(text)
    assert [d.entity_type for d in dets] == [EntityType.PAN, EntityType.GSTIN]


def test_cpf_detection():
    detector = RegexDetector(entities={EntityType.CPF})
    # Made-up number with valid check digits.
    dets = detector.detect("CPF 529.982.247-25")
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.CPF
    assert dets[0].value == "529.982.247-25"


def test_cpf_invalid_check_digit():
    detector = RegexDetector(entities={EntityType.CPF})
    assert len(detector.detect("CPF 529.982.247-26")) == 0
    # The last digit fits the wrong one before it.
    assert len(detector.detect("CPF 529.982.247-33")) == 0


def test_cpf_repeated_digits_rejected():
    detector = RegexDetector(entities={EntityType.CPF})
    # Passes the check-digit sums, but is not a real CPF.
    assert len(detector.detect("CPF 111.111.111-11")) == 0


def test_cpf_bare_digits_not_detected():
    detector = RegexDetector(entities={EntityType.CPF})
    assert len(detector.detect("Number: 52998224725")) == 0


def test_uk_ni_number_detection():
    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    text = "NI number: AB123456C"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.UK_NI_NUMBER
    assert dets[0].value == "AB123456C"


def test_uk_ni_number_grouped_detection():
    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    text = "NI number: AB 12 34 56 C"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.UK_NI_NUMBER
    assert dets[0].value == "AB 12 34 56 C"


def test_uk_ni_number_suffix_range():
    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    # The final letter runs A-D only.
    assert len(detector.detect("NI: AB123456D")) == 1
    assert len(detector.detect("NI: AB123456E")) == 0
    # The suffix is required.
    assert len(detector.detect("NI: AB123456")) == 0


def test_uk_ni_number_invalid_prefix_letters():
    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    # D, F, I, Q, U and V are not used in either prefix position.
    for letter in "DFIQUV":
        assert len(detector.detect(f"NI: {letter}B123456C")) == 0
        assert len(detector.detect(f"NI: A{letter}123456C")) == 0
    # O is only disallowed in the second position.
    assert len(detector.detect("NI: AO123456C")) == 0
    assert len(detector.detect("NI: OA123456C")) == 1


def test_uk_ni_number_banned_prefix_pairs():
    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    # These pairs are never issued even though each letter is allowed alone.
    for pair in ("BG", "GB", "KN", "NK", "NT", "TN", "ZZ"):
        assert len(detector.detect(f"NI: {pair}123456C")) == 0
        assert len(detector.detect(f"NI: {pair} 12 34 56 C")) == 0


def test_uk_ni_number_wrong_digit_counts():
    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    assert len(detector.detect("NI: AB12345C")) == 0
    assert len(detector.detect("NI: AB1234567C")) == 0
    # The grouped form must be grouped as 2-2-2.
    assert len(detector.detect("NI: AB 123 45 56 C")) == 0
    assert len(detector.detect("NI: AB 12 34 56C")) == 0


def test_uk_ni_number_no_match_inside_longer_token():
    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    assert len(detector.detect("Code XAB123456C here")) == 0
    assert len(detector.detect("Code AB123456C9 here")) == 0
    assert len(detector.detect("Code XAB 12 34 56 C here")) == 0


def test_uk_ni_number_no_match_on_lowercase():
    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    assert len(detector.detect("NI: ab123456c")) == 0


def test_uk_ni_number_registered_and_filterable():
    assert EntityType.UK_NI_NUMBER in REGEX_ENTITIES
    assert EntityType.UK_NI_NUMBER in DEFAULT_ENTITIES

    text = "Email alice@test.com, NI number AB123456C"
    detector = RegexDetector(entities={EntityType.EMAIL_ADDRESS})
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.EMAIL_ADDRESS

    detector = RegexDetector(entities={EntityType.UK_NI_NUMBER})
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.UK_NI_NUMBER
