"""Tests for the regex detection engine."""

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


def test_url_detection():
    detector = RegexDetector(entities={EntityType.URL})
    text = "Visit https://example.com/path?q=1 for more."
    dets = detector.detect(text)
    assert len(dets) == 1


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


def test_short_key_lookalikes_not_detected():
    detector = RegexDetector(entities={EntityType.API_KEY})
    text = "sk_live_short xoxb-short xapp-short AIzaTooShort hf_short"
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
