# src/api/main.py
import os

import pandas as pd
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import JSONResponse

from src.access.rbac import get_current_user, require_permission
from src.pii.anonymizer import MedVietAnonymizer

app = FastAPI(title="MedViet Data API", version="1.0.0")
anonymizer = MedVietAnonymizer()

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RAW_DATA_PATH = os.path.join(_BASE_DIR, "data", "raw", "patients_raw.csv")


@app.get("/api/patients/raw")
@require_permission(resource="patient_data", action="read")
async def get_raw_patients(current_user: dict = Depends(get_current_user)):
    """Return first 10 raw patient records (admin only)."""
    if not os.path.exists(RAW_DATA_PATH):
        raise HTTPException(status_code=404, detail="Raw patient data not found")

    df = pd.read_csv(
        RAW_DATA_PATH, dtype={"cccd": str, "so_dien_thoai": str}
    ).head(10)
    return JSONResponse(content=df.to_dict(orient="records"))


@app.get("/api/patients/anonymized")
@require_permission(resource="training_data", action="read")
async def get_anonymized_patients(current_user: dict = Depends(get_current_user)):
    """Return anonymized patient data for model training."""
    if not os.path.exists(RAW_DATA_PATH):
        raise HTTPException(status_code=404, detail="Raw patient data not found")

    df = pd.read_csv(RAW_DATA_PATH, dtype={"cccd": str, "so_dien_thoai": str})
    df_anon = anonymizer.anonymize_dataframe(df).head(10)
    return JSONResponse(content=df_anon.to_dict(orient="records"))


@app.get("/api/metrics/aggregated")
@require_permission(resource="aggregated_metrics", action="read")
async def get_aggregated_metrics(current_user: dict = Depends(get_current_user)):
    """Return aggregated metrics without PII."""
    if not os.path.exists(RAW_DATA_PATH):
        raise HTTPException(status_code=404, detail="Raw patient data not found")

    df = pd.read_csv(RAW_DATA_PATH, dtype={"cccd": str, "so_dien_thoai": str})
    by_condition = df.groupby("benh").size().to_dict()
    return {
        "total_patients": len(df),
        "patients_by_condition": by_condition,
        "avg_test_result": round(df["ket_qua_xet_nghiem"].mean(), 2),
    }


@app.delete("/api/patients/{patient_id}")
@require_permission(resource="patient_data", action="delete")
async def delete_patient(
    patient_id: str, current_user: dict = Depends(get_current_user)
):
    """Delete a patient record (admin only)."""
    return {"status": "deleted", "patient_id": patient_id}


@app.get("/health")
async def health():
    return {"status": "ok", "service": "MedViet Data API"}
