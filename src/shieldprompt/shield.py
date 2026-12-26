"""Core Shield engine — mask and unmask text through the vault."""

from __future__ import annotations

import re
from typing import Optional

from .detector.hybrid import HybridDetector
from .detector.regex_engine import RegexDetector, merge_overlaps
from .entities import DEFAULT_ENTITIES, NER_ENTITIES, EntityType
from .vault import Vault, get_vault


# Matches our own token format: [ENTITY_N]. If a user types one of these
# directly, unmask would replace it with a real value from the vault, leaking
# an earlier secret. Neutralize by inserting a zero-width space so the bracket
# text survives for the user but does not match the vault key.
_TOKEN_SHAPE = re.compile(r"\[([A-Z][A-Z_]*_\d+)\]")


def _neutralize_user_tokens(text: str) -> str:
    return _TOKEN_SHAPE.sub(lambda m: "[\u200b" + m.group(1) + "]", text)


class Shield:
    """The main ShieldPrompt engine.

    Detects PII in text, replaces it with tokens, and can restore
    tokens back to their original values.

    Args:
        entities: Set of entity types to detect. Defaults to common PII types.
        use_ner: Whether to use the NER model. Enabled by default; failures raise instead of exposing text.
        ner_model: HuggingFace model name for NER.
        ner_threshold: Minimum confidence for NER detections.
        vault: Optional vault instance. Uses context-local vault if None.
        spacy_model: spaCy model used to find names, companies and places.
    """

    def __init__(
        self,
        entities: Optional[set[str]] = None,
        use_ner: Optional[bool] = None,
        ner_model: str = "dslim/bert-base-NER",
        ner_threshold: float = 0.5,
        vault: Optional[Vault] = None,
        spacy_model: str = "en_core_web_sm",
    ) -> None:
        self._entities = (
            {EntityType(e) if isinstance(e, str) else e for e in entities}
            if entities is not None
            else set(DEFAULT_ENTITIES)
        )
        self._vault = vault

        # Use HybridDetector whenever a contextual entity is requested.
        # Explicit use_ner=False opts into reduced regex-only protection.
        needs_ner_category = bool(self._entities & NER_ENTITIES)
        if not needs_ner_category:
            self._detector = RegexDetector(entities=self._entities)
        else:
            self._detector = HybridDetector(
                entities=self._entities,
                ner_model=ner_model,
                ner_threshold=ner_threshold,
                spacy_model=spacy_model,
                use_ner=False if use_ner is False else True,
            )

    @property
    def vault(self) -> Vault:
        return self._vault if self._vault else get_vault()

    def mask(self, text: str) -> str:
        """Detect PII and replace with tokens. Returns masked text."""
        text = _neutralize_user_tokens(text)
        detections = merge_overlaps(text, self._detector.detect(text))
        if not detections:
            return text

        # merge_overlaps returns the finds in reading order, so the first name is [PERSON_1].
        pieces: list[str] = []
        end = 0
        for det in detections:
            pieces.append(text[end:det.start])
            pieces.append(self.vault.store(det.entity_type, det.value))
            end = det.end
        pieces.append(text[end:])
        return "".join(pieces)

    def unmask(self, text: str) -> str:
        """Restore tokens in text back to their real values."""
        return self.vault.restore_text(text)

    def mask_and_track(self, text: str) -> tuple[str, dict[str, str]]:
        """Mask text and return (masked_text, mappings_dict)."""
        masked = self.mask(text)
        return masked, self.vault.mappings

    def clear(self) -> None:
        """Clear the vault mappings."""
        self.vault.clear()

