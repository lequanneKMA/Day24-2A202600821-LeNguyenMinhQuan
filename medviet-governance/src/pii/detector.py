# src/pii/detector.py
from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern, RecognizerRegistry
from presidio_analyzer.nlp_engine import SlimSpacyNlpEngine

PII_ENTITIES = ["PERSON", "EMAIL_ADDRESS", "VN_CCCD", "VN_PHONE"]


def _normalize_pii_value(column: str, value: str) -> str:
    """Restore leading zeros lost when numeric columns are loaded from CSV."""
    value = str(value).strip()
    if column == "so_dien_thoai" and value.isdigit() and len(value) == 9:
        return f"0{value}"
    if column == "cccd" and value.isdigit() and len(value) < 12:
        return value.zfill(12)
    return value


def build_vietnamese_analyzer() -> AnalyzerEngine:
    """Build AnalyzerEngine with custom Vietnamese recognizers."""

    cccd_pattern = Pattern(
        name="cccd_pattern",
        regex=r"\b\d{12}\b",
        score=0.9,
    )
    cccd_recognizer = PatternRecognizer(
        supported_entity="VN_CCCD",
        patterns=[cccd_pattern],
        context=["cccd", "căn cước", "chứng minh", "cmnd"],
        supported_language="vi",
    )

    phone_recognizer = PatternRecognizer(
        supported_entity="VN_PHONE",
        patterns=[
            Pattern(
                name="vn_phone",
                regex=r"\b(?:0[35789]\d{8}|[35789]\d{8})\b",
                score=0.85,
            )
        ],
        context=["điện thoại", "sdt", "phone", "liên hệ"],
        supported_language="vi",
    )

    name_recognizer = PatternRecognizer(
        supported_entity="PERSON",
        patterns=[
            Pattern(
                name="vn_name",
                regex=r"[A-Za-zÀ-ỹà-ỹ]+(?:\s+[A-Za-zÀ-ỹà-ỹ]+)+",
                score=0.75,
            )
        ],
        supported_language="vi",
    )

    email_recognizer = PatternRecognizer(
        supported_entity="EMAIL_ADDRESS",
        patterns=[
            Pattern(
                name="email_pattern",
                regex=r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                score=0.9,
            )
        ],
        context=["email", "mail", "liên hệ"],
        supported_language="vi",
    )

    nlp_engine = SlimSpacyNlpEngine(
        supported_languages=["vi"],
        generic_tokenizer="blank",
        auto_download=False,
    )

    registry = RecognizerRegistry(supported_languages=["vi"])
    registry.add_recognizer(cccd_recognizer)
    registry.add_recognizer(phone_recognizer)
    registry.add_recognizer(name_recognizer)
    registry.add_recognizer(email_recognizer)

    analyzer = AnalyzerEngine(
        registry=registry,
        nlp_engine=nlp_engine,
        supported_languages=["vi"],
    )

    return analyzer


def detect_pii(text: str, analyzer: AnalyzerEngine) -> list:
    """Detect PII in Vietnamese text."""
    if not text or not str(text).strip():
        return []

    results = analyzer.analyze(
        text=str(text),
        language="vi",
        entities=PII_ENTITIES,
    )
    return results
