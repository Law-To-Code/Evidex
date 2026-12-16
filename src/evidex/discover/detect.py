"""Value detectors for sampled column values.

`PatternDetector` needs nothing outside the standard library and finds e-mail addresses, phone
numbers, payment card numbers (Luhn check), IBANs (mod-97 check) and IPv4 addresses.
`PresidioDetector` wraps Microsoft Presidio Analyzer when the `presidio` extra is installed.

Detectors return only entity counts. Sampled values are never written anywhere by evidex.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable
from typing import Protocol


class ValueDetector(Protocol):
    name: str

    def analyze(self, values: Iterable[str]) -> Counter[str]:
        """Return, for each entity type, how many of the values contain it at least once."""
        ...


_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"(?<![\w])\+?\d[\d ().-]{6,18}\d(?![\w])")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _iban_ok(text: str) -> bool:
    s = text.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    number = "".join(str(int(c, 36)) for c in moved)
    return int(number) % 97 == 1


def _phone_ok(text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    if not 8 <= len(digits) <= 15:
        return False
    if text.startswith("+"):
        return True
    # Dates, times and decimals are not phone numbers.
    if re.search(r"\d{4}-\d{1,2}-\d{1,2}|\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|\d\.\d", text):
        return False
    return bool(re.search(r"[ ()-]", text))


class PatternDetector:
    name = "patterns"

    def analyze(self, values: Iterable[str]) -> Counter[str]:
        hits: Counter[str] = Counter()
        for value in values:
            found: set[str] = set()
            if _EMAIL.search(value):
                found.add("EMAIL_ADDRESS")
            for m in _CARD.finditer(value):
                digits = re.sub(r"\D", "", m.group(0))
                if 13 <= len(digits) <= 19 and _luhn(digits):
                    found.add("CREDIT_CARD")
            for m in _IBAN.finditer(value):
                if _iban_ok(m.group(0)):
                    found.add("IBAN_CODE")
            for m in _IPV4.finditer(value):
                try:
                    ipaddress.IPv4Address(m.group(0))
                except ValueError:
                    continue
                found.add("IP_ADDRESS")
            if "CREDIT_CARD" not in found and "IP_ADDRESS" not in found:
                for m in _PHONE.finditer(value):
                    if _phone_ok(m.group(0)):
                        found.add("PHONE_NUMBER")
                        break
            hits.update(found)
        return hits


# The small English model (about 12 MB). Presidio's own default is the large one (several hundred MB).
DEFAULT_SPACY_MODEL = "en_core_web_sm"


def _use_bundled_suffix_list() -> None:  # pragma: no cover - needs Presidio
    """Make tldextract use the suffix list it ships with, offline and without a cache.

    Presidio's e-mail recognizer calls tldextract, which by default downloads the
    public suffix list from the internet on first use and caches it in the home
    folder. Evidex blocks that download anyway; this stops the attempt and its noisy
    error output, and keeps tldextract from writing files.
    """
    try:
        import tldextract
    except ImportError:
        return
    tldextract.extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


class PresidioDetector:
    """Presidio Analyzer on each value. Needs `pip install "evidex[presidio]"` and a spaCy model."""

    name = "presidio"

    def __init__(
        self,
        language: str = "en",
        threshold: float = 0.5,
        engine=None,
        model: str | None = DEFAULT_SPACY_MODEL,
    ):
        if engine is None:  # pragma: no cover - needs Presidio and a spaCy model
            try:
                import spacy.util
                from presidio_analyzer import AnalyzerEngine
                from presidio_analyzer.nlp_engine import NlpEngineProvider
            except ImportError as exc:
                raise RuntimeError('Presidio is not installed: pip install -e ".[presidio]"') from exc
            model = model or DEFAULT_SPACY_MODEL
            # Presidio downloads a missing language model by itself. Evidex never downloads
            # anything while it runs, so the model has to be installed beforehand.
            if not spacy.util.is_package(model):
                raise RuntimeError(
                    f"The spaCy language model {model} is not installed, and Evidex does not download "
                    f"anything while it runs. Install it yourself first: python -m spacy download {model}"
                )
            _use_bundled_suffix_list()
            models = [{"lang_code": language, "model_name": model}]
            config = {"nlp_engine_name": "spacy", "models": models}
            nlp = NlpEngineProvider(nlp_configuration=config).create_engine()
            engine = AnalyzerEngine(nlp_engine=nlp, supported_languages=[language])
        self.engine = engine
        self.language = language
        self.threshold = threshold

    def analyze(self, values: Iterable[str]) -> Counter[str]:
        hits: Counter[str] = Counter()
        for value in values:
            results = self.engine.analyze(text=value, language=self.language)
            hits.update({r.entity_type for r in results if r.score >= self.threshold})
        return hits
