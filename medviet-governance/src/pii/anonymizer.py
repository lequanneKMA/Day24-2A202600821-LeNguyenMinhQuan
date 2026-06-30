# src/pii/anonymizer.py
import random

import pandas as pd
from faker import Faker
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from .detector import build_vietnamese_analyzer, detect_pii, _normalize_pii_value

fake = Faker("vi_VN")


def _fake_cccd() -> str:
    return (str(random.randint(0, 9)) + "".join(
        str(random.randint(0, 9)) for _ in range(11)
    )).zfill(12)


def _fake_phone() -> str:
    return (
        f"0{random.choice([3, 5, 7, 8, 9])}"
        + "".join(str(random.randint(0, 9)) for _ in range(8))
    )


class MedVietAnonymizer:

    def __init__(self):
        self.analyzer = build_vietnamese_analyzer()
        self.anonymizer = AnonymizerEngine()

    def anonymize_text(self, text: str, strategy: str = "replace") -> str:
        """Anonymize text using the selected strategy."""
        if text is None or (isinstance(text, float) and pd.isna(text)):
            return text

        text = str(text)
        results = detect_pii(text, self.analyzer)
        if not results:
            return text

        operators = {}

        if strategy == "replace":
            operators = {
                "PERSON": OperatorConfig("replace", {"new_value": fake.name()}),
                "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": fake.email()}),
                "VN_CCCD": OperatorConfig("replace", {"new_value": _fake_cccd()}),
                "VN_PHONE": OperatorConfig("replace", {"new_value": _fake_phone()}),
            }
        elif strategy == "mask":
            mask_cfg = {"masking_char": "*", "chars_to_mask": 100, "from_end": False}
            operators = {
                "PERSON": OperatorConfig("mask", mask_cfg),
                "EMAIL_ADDRESS": OperatorConfig("mask", mask_cfg),
                "VN_CCCD": OperatorConfig("mask", mask_cfg),
                "VN_PHONE": OperatorConfig("mask", mask_cfg),
            }
        elif strategy == "hash":
            operators = {
                "PERSON": OperatorConfig("hash", {"hash_type": "sha256"}),
                "EMAIL_ADDRESS": OperatorConfig("hash", {"hash_type": "sha256"}),
                "VN_CCCD": OperatorConfig("hash", {"hash_type": "sha256"}),
                "VN_PHONE": OperatorConfig("hash", {"hash_type": "sha256"}),
            }

        anonymized = self.anonymizer.anonymize(
            text=text,
            analyzer_results=results,
            operators=operators,
        )
        return anonymized.text

    def anonymize_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Anonymize PII columns while preserving training-safe fields."""
        df_anon = df.copy()

        for col in ["ho_ten", "dia_chi", "email", "bac_si_phu_trach"]:
            if col in df_anon.columns:
                df_anon[col] = df_anon[col].apply(
                    lambda x: self.anonymize_text(x, strategy="replace")
                )

        if "cccd" in df_anon.columns:
            df_anon["cccd"] = [_fake_cccd() for _ in range(len(df_anon))]
            df_anon["cccd"] = df_anon["cccd"].astype(str)

        if "so_dien_thoai" in df_anon.columns:
            df_anon["so_dien_thoai"] = [_fake_phone() for _ in range(len(df_anon))]
            df_anon["so_dien_thoai"] = df_anon["so_dien_thoai"].astype(str)

        return df_anon

    def calculate_detection_rate(
        self, original_df: pd.DataFrame, pii_columns: list
    ) -> float:
        """Calculate percentage of PII cells successfully detected."""
        total = 0
        detected = 0

        for col in pii_columns:
            if col not in original_df.columns:
                continue
            for value in original_df[col].astype(str):
                total += 1
                normalized = _normalize_pii_value(col, value)
                results = detect_pii(normalized, self.analyzer)
                if len(results) > 0:
                    detected += 1

        return detected / total if total > 0 else 0.0
