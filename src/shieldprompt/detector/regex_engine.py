"""Deterministic PII detection via regex patterns."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Optional

from ..entities import EntityType


_ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}
_DASH_CHARS = {"\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2212"}
_SPACE_CHARS = {"\u00a0", "\u2007", "\u202f", "\u2009", "\u200a", "\u2002", "\u2003"}


def _normalize_with_offsets(text: str):
    """Normalize each source character and retain its original span.

    Compatibility expansions may change length. Format characters are removed
    so inserting invisible characters cannot split a credential pattern.
    """
    chars, offsets = [], []
    for index, source in enumerate(text):
        for ch in unicodedata.normalize("NFKC", source):
            if ch in _ZERO_WIDTH or unicodedata.category(ch) == "Cf":
                continue
            if ch in _DASH_CHARS:
                ch = "-"
            elif ch in _SPACE_CHARS:
                ch = " "
            chars.append(ch)
            offsets.append((index, index + 1))
    return "".join(chars), offsets


def _normalize_for_match(text: str) -> str:
    return _normalize_with_offsets(text)[0]


@dataclass
class Detection:
    """A detected PII span."""
    entity_type: str
    value: str
    start: int
    end: int
    score: float = 1.0


def _jwt_check(token: str) -> bool:
    """True if the first JWT part decodes (base64url) to a JSON object with an `alg` key."""
    header = token.split(".", 1)[0]
    try:
        decoded = base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))
        parsed = json.loads(decoded)
    except (ValueError, RecursionError):
        return False
    return isinstance(parsed, dict) and "alg" in parsed


# Ranges with addresses in use (IANA). `nums[1::2]`, `A::B` and `cafe::bad` also parse as
# addresses, but fall outside them.
_IPV6_RANGES = [
    ipaddress.IPv6Network(net)
    for net in (
        "2000::/3",  # public
        "fc00::/7",  # private
        "fe80::/9",  # link-local, and the older site-local
        "ff00::/8",  # multicast
        "5f00::/16",  # segment routing
        "::ffff:0:0/96",  # an IPv4 address inside
        "64:ff9b::/32",  # same, through NAT64
    )
]


def _ipv6_check(candidate: str) -> bool:
    """True if candidate is an IPv6 address in one of the ranges above."""
    try:
        ip = ipaddress.IPv6Address(candidate)
    except ValueError:
        return False
    return any(ip in net for net in _IPV6_RANGES)


def _luhn_check(number: str) -> bool:
    """Validate a credit card number using the Luhn algorithm."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13:
        return False
    odd_digits = digits[-1::-2]
    even_digits = digits[-2::-2]
    total = sum(odd_digits)
    for d in even_digits:
        total += sum(divmod(d * 2, 10))
    return total % 10 == 0



# Verhoeff dihedral-group tables, as used by the Aadhaar check digit.
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def _verhoeff_check(number: str) -> bool:
    """Validate a 12-digit Aadhaar number using its Verhoeff check digit."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) != 12:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[index % 8][digit]]
    return checksum == 0


def _cpf_check(number: str) -> bool:
    """Validate a Brazilian CPF using its two check digits."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    first = sum(digits[i] * (10 - i) for i in range(9)) * 10 % 11 % 10
    second = sum(digits[i] * (11 - i) for i in range(10)) * 10 % 11 % 10
    return first == digits[9] and second == digits[10]


_GSTIN_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _gstin_check(gstin: str) -> bool:
    """Validate an Indian GSTIN using its check character."""
    if len(gstin) != 15:
        return False
    total = 0
    for index, char in enumerate(gstin[:14]):
        value = _GSTIN_ALPHABET.find(char)
        if value < 0:
            return False
        if index % 2:
            value *= 2
        total += value // 36 + value % 36
    return gstin[14] == _GSTIN_ALPHABET[(36 - total % 36) % 36]


# Used by URL_CREDENTIALS to tell a password from the text after a URL, such as the next field in
# `http://localhost:3000|ann@example.com`. The email address may have other fields before it.
_URL_HOST = r"(?:\[[0-9A-Fa-f:.]+\]|[\w.\-]+)"
_THEN_EMAIL = (
    r"(?:[^\s/?#@\"<>]*[,;|:='(\[{])?[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
)
_NEXT_FIELD = rf"(?:[')\]}}]*[,;|]|'[:=)\]}}]){_THEN_EMAIL}"

# Patterns: (entity_type, compiled_regex, validator_func_or_None)
_PATTERNS: list[tuple[str, re.Pattern, Optional[callable]]] = [
    (
        EntityType.API_KEY,
        re.compile(
            # Webhooks grant access to the channel. JSON logs can escape each
            # slash more than once when a payload is nested inside a string.
            (
                r"https?://(?:"
                r"hooks\.slack(?:-gov)?\.com(?::443|:80)?/(?:services|workflows|triggers)"
                r"(?:/[A-Za-z0-9_-]+){3,4}"
                r"|(?:(?:ptb|canary)\.)?(?:discord|discordapp)\.com(?::443|:80)?"
                r"/api/(?:v\d+/)?webhooks/\d+/[A-Za-z0-9_-]+"
                r")"
            ).replace("/", r"\\*/"),
            re.IGNORECASE,
        ),
        None,
    ),
    (
        EntityType.EMAIL_ADDRESS,
        re.compile(
            # An address is at most 256 characters (RFC 5321). Without a limit, long text full of
            # dots or dashes takes quadratic time.
            r"\b[A-Za-z0-9._%+\-]{1,256}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
        ),
        None,
    ),
    (
        EntityType.PHONE_NUMBER,
        re.compile(
            r"(?<!\d)"
            # Plain digits between two hex letters are part of a hash or a wallet address.
            r"(?!(?<=[A-Fa-f])[0-9]{10,11}[A-Fa-f])"
            r"(?:\+?1[\s\-.]?)?"
            r"(?:\(?\d{3}\)?[\s\-.]?)"
            r"\d{3}[\s\-.]?\d{4}"
            r"(?!\d)"
        ),
        None,
    ),
    (
        EntityType.PHONE_NUMBER,
        re.compile(
            # Outside North America: a plus, the country code and up to 15 digits in all. The
            # date is for diffs, where an added line starts with a plus.
            r"(?<!\d)\+(?![01]|20\d\d-\d\d-\d\d)(?:\d\d|7)"
            # Text can wrap inside a number. Most numbers are complete after 11 digits, so from
            # there on the next line is left alone, even if that cuts the end off a longer one.
            # A list item like `2. Call back` is left alone too.
            r"(?:(?:[ \t\r.()/-]|\n(?![ \t]*\d\d?[.)]\s+[^\s\d]))*\d){5,9}"
            r"(?:[ \t.()/-]*\d){0,4}(?!\d)"
        ),
        None,
    ),
    (
        EntityType.CREDIT_CARD,
        re.compile(
            r"\b(?:\d[ \-]*?){13,19}\b"
        ),
        _luhn_check,
    ),
    (
        EntityType.SSN,
        re.compile(
            r"\b(?!000|666|9\d{2})\d{3}[\s\-]?(?!00)\d{2}[\s\-]?(?!0000)\d{4}\b"
        ),
        None,
    ),
    (
        EntityType.PAN,
        re.compile(
            r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"
        ),
        None,
    ),
    (
        EntityType.AADHAAR,
        re.compile(
            r"\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b"
        ),
        _verhoeff_check,
    ),
    (
        EntityType.GSTIN,
        re.compile(
            r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"
        ),
        _gstin_check,
    ),
    (
        EntityType.CPF,
        re.compile(
            # Written form only; eleven bare digits look like too many other numbers.
            r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"
        ),
        _cpf_check,
    ),
    (
        EntityType.UK_NI_NUMBER,
        re.compile(
            r"\b(?!(?:BG|GB|KN|NK|NT|TN|ZZ))"
            r"[ABCEGHJKLMNOPRSTWXYZ][ABCEGHJKLMNPRSTWXYZ]"
            r"(?:\d{6}[A-D]| \d{2} \d{2} \d{2} [A-D])\b"
        ),
        None,
    ),
    (
        EntityType.IP_ADDRESS,
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        ),
        None,
    ),
    (
        # Loose candidate; _ipv6_check rejects times (12:30:45), MAC addresses, and `std::vector`.
        EntityType.IP_ADDRESS,
        re.compile(
            r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,8}"
            r"(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})(?![\w:])"
        ),
        _ipv6_check,
    ),
    (
        EntityType.IBAN,
        re.compile(
            r"\b[A-Z]{2}\d{2}[\s]?[\dA-Z]{4}[\s]?(?:[\dA-Z]{4}[\s]?){2,7}[\dA-Z]{1,4}\b"
        ),
        None,
    ),
    (
        EntityType.URL,
        re.compile(
            r"https?://[^\s<>\"']{3,}"
        ),
        None,
    ),
    (
        EntityType.AWS_KEY,
        re.compile(
            r"\b(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b"
        ),
        None,
    ),
    (
        EntityType.API_KEY,
        re.compile(
            r"(?<![A-Za-z0-9_])(?:"
            r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|gh[pousr]_[A-Za-z0-9]{36,}"
            # Stripe secret/restricted keys use underscores, so the sk- form misses them.
            r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
            # Slack bot/user/app/session tokens, plus Socket Mode app-level tokens.
            r"|xox[bpas]-[A-Za-z0-9-]{10,}"
            r"|xapp-[A-Za-z0-9-]{10,}"
            # Google API keys are AIza followed by exactly 35 characters.
            r"|AIza[0-9A-Za-z_-]{35}"
            # Hugging Face access tokens.
            r"|hf_[A-Za-z0-9]{20,}"
            # GitLab personal, deploy, runner and trigger tokens.
            r"|gl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}"
            # npm access tokens; npm_config_* env names have an underscore here.
            r"|npm_[A-Za-z0-9]{36,}"
            r")(?![A-Za-z0-9_-])"
        ),
        None,
    ),
    (
        EntityType.JWT,
        re.compile(
            # `{` followed by a quote or a space is `ey` in base64, and `ew` before a line break.
            # The signature is empty when alg is "none".
            r"(?<![A-Za-z0-9_-])e[wy][A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
        ),
        _jwt_check,
    ),
    (
        # Whole PEM block from BEGIN to the matching END; PUBLIC KEY and CERTIFICATE don't match.
        EntityType.PRIVATE_KEY,
        re.compile(
            r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
            r"(?:(?!-----)[\s\S])*"
            r"-----END \1-----"
        ),
        None,
    ),
    (
        # The `user:password` or `:password` part of a URL. The host and the path stay readable.
        EntityType.URL_CREDENTIALS,
        re.compile(
            r"(?:(?P<quote>')[A-Za-z][A-Za-z0-9+.\-]*|[A-Za-z0-9+.\-])://(?:"
            # Not credentials: a host and a port, or a quoted or piped URL, and then another field.
            # An apostrophe is valid in a user name, so it only ends a URL that starts with one.
            rf"(?(quote)(?!{_URL_HOST}'[,;:=)\]}}]{_THEN_EMAIL}))"
            rf"(?!{_URL_HOST}(?::\d{{1,5}}|(?=[')\]}}]*\|)){_NEXT_FIELD})"
            r"(?P<value>[^\s/?#:@\"<>\[]*:"
            # Up to the last @ before the path, because people forget to escape one in a password.
            # An @ before a host and another field ends the password earlier.
            rf"(?:[^\s/?#@\"<>]|@(?!{_URL_HOST}(?::\d{{1,5}})?{_NEXT_FIELD}))+)(?=@))?"
        ),
        None,
    ),
    # Conservatively cover common numeric birth dates even without a label.
    (
        EntityType.DATE_OF_BIRTH,
        re.compile(r"\b(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{4})\b"),
        None,
    ),
    (
        EntityType.MONEY,
        re.compile(r"(?<!\w)(?:[$€£¥]\s*\d+(?:[,.]\d+)*|(?:USD|EUR|GBP|JPY|CAD|AUD)\s+\d+(?:[,.]\d+)*|\d+(?:[,.]\d+)*\s+(?:USD|EUR|GBP|JPY|CAD|AUD))(?!\w)", re.IGNORECASE),
        None,
    ),
]


def _drop_emails_in_credentials(detections: list[Detection]) -> list[Detection]:
    """`pass@db.example.com` in a URL looks like an email address and would hide the host."""
    covered = {
        index
        for det in detections
        if det.entity_type == EntityType.URL_CREDENTIALS
        for index in range(det.start, det.end)
    }
    return [
        det
        for det in detections
        if det.entity_type != EntityType.EMAIL_ADDRESS or det.start not in covered
    ]


class RegexDetector:
    """Fast, deterministic PII detector using compiled regex patterns."""

    def __init__(self, entities: Optional[set[str]] = None) -> None:
        self._entities = entities

    def detect(self, text: str) -> list[Detection]:
        """Scan text and return all detected PII spans."""
        detections: list[Detection] = []
        # Match normalized text and map each span back to the original source.
        search_text, offsets = _normalize_with_offsets(text)

        for entity_type, pattern, validator in _PATTERNS:
            if self._entities is not None and entity_type not in self._entities:
                continue

            # A pattern that has to look at the text before a find names the find `value`.
            group = "value" if "value" in pattern.groupindex else 0
            for match in pattern.finditer(search_text):
                if match.group(group) is None:
                    continue
                # Store the original (un-normalized) substring so the vault
                # round-trips what the user actually wrote.
                start, end = offsets[match.start(group)][0], offsets[match.end(group) - 1][1]
                value = text[start:end]
                if validator and not validator(match.group(group)):
                    continue
                detections.append(
                    Detection(
                        entity_type=entity_type,
                        value=value,
                        start=start,
                        end=end,
                    )
                )

        return _drop_emails_in_credentials(detections)



def merge_overlaps(text: str, detections: list[Detection]) -> list[Detection]:
    """Mask the union of every overlapping span; never discard exposed tails."""
    merged: list[Detection] = []
    for det in sorted(detections, key=lambda d: (d.start, -d.end)):
        if not (0 <= det.start < det.end <= len(text)):
            raise ValueError("Detector returned an invalid source span")
        if merged and det.start < merged[-1].end:
            previous = merged[-1]
            previous.end = max(previous.end, det.end)
            previous.value = text[previous.start:previous.end]
        else:
            merged.append(Detection(det.entity_type, text[det.start:det.end],
                                    det.start, det.end, det.score))
    return merged
