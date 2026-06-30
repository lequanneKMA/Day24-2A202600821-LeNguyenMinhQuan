# src/quality/validation.py
import re

import pandas as pd
import great_expectations as gx
from great_expectations.core.expectation_suite import ExpectationSuite

VALID_CONDITIONS = ["Tiểu đường", "Huyết áp cao", "Tim mạch", "Khỏe mạnh"]
IMPORTANT_COLUMNS = [
    "patient_id",
    "ho_ten",
    "cccd",
    "email",
    "benh",
    "ket_qua_xet_nghiem",
]


def build_patient_expectation_suite() -> ExpectationSuite:
    """Create expectation suite for patient data quality checks."""
    context = gx.get_context()
    suite = context.add_expectation_suite("patient_data_suite")

    df = pd.read_csv("data/raw/patients_raw.csv")
    validator = context.sources.pandas_default.read_dataframe(df)

    validator.expect_column_values_to_not_be_null("patient_id")

    validator.expect_column_value_lengths_to_equal(column="cccd", value=12)

    validator.expect_column_values_to_be_between(
        column="ket_qua_xet_nghiem",
        min_value=0,
        max_value=50,
    )

    validator.expect_column_values_to_be_in_set(
        column="benh",
        value_set=VALID_CONDITIONS,
    )

    validator.expect_column_values_to_match_regex(
        column="email",
        regex=r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$",
    )

    validator.expect_column_values_to_be_unique(column="patient_id")

    validator.save_expectation_suite()
    return suite


def validate_anonymized_data(filepath: str) -> dict:
    """Validate anonymized patient data against governance rules."""
    df = pd.read_csv(
        filepath, dtype={"cccd": str, "so_dien_thoai": str}
    )
    raw_df = pd.read_csv(
        "data/raw/patients_raw.csv", dtype={"cccd": str, "so_dien_thoai": str}
    )

    results = {
        "success": True,
        "failed_checks": [],
        "stats": {
            "total_rows": len(df),
            "columns": list(df.columns),
        },
    }

    original_cccds = set(raw_df["cccd"].astype(str))
    leaked_cccds = df["cccd"].astype(str).isin(original_cccds).sum()
    if leaked_cccds > 0:
        results["success"] = False
        results["failed_checks"].append(
            f"Found {leaked_cccds} original CCCD values in anonymized data"
        )

    null_counts = df[IMPORTANT_COLUMNS].isnull().sum()
    null_columns = null_counts[null_counts > 0]
    if not null_columns.empty:
        results["success"] = False
        results["failed_checks"].append(
            f"Null values found in columns: {null_columns.to_dict()}"
        )

    if len(df) != len(raw_df):
        results["success"] = False
        results["failed_checks"].append(
            f"Row count mismatch: anonymized={len(df)}, original={len(raw_df)}"
        )

    cccd_pattern = re.compile(r"^\d{12}$")
    normalized_cccd = df["cccd"].astype(str).str.zfill(12)
    if not normalized_cccd.str.match(cccd_pattern).all():
        results["success"] = False
        results["failed_checks"].append("CCCD column contains invalid format")

    return results
