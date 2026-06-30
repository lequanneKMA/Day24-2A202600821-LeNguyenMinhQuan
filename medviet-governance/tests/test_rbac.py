# tests/test_rbac.py
import os

import pytest
from fastapi.testclient import TestClient

from src.api.main import app

client = TestClient(app)


class TestRBACAPI:

    def test_health_no_auth(self):
        response = client.get("/health")
        assert response.status_code == 200

    def test_raw_patients_admin_allowed(self):
        response = client.get(
            "/api/patients/raw",
            headers={"Authorization": "Bearer token-alice"},
        )
        assert response.status_code == 200
        assert len(response.json()) <= 10

    def test_raw_patients_ml_engineer_denied(self):
        response = client.get(
            "/api/patients/raw",
            headers={"Authorization": "Bearer token-bob"},
        )
        assert response.status_code == 403

    def test_anonymized_ml_engineer_allowed(self):
        response = client.get(
            "/api/patients/anonymized",
            headers={"Authorization": "Bearer token-bob"},
        )
        assert response.status_code == 200

    def test_aggregated_data_analyst_allowed(self):
        response = client.get(
            "/api/metrics/aggregated",
            headers={"Authorization": "Bearer token-carol"},
        )
        assert response.status_code == 200
        assert "total_patients" in response.json()

    def test_delete_admin_allowed(self):
        response = client.delete(
            "/api/patients/test-id",
            headers={"Authorization": "Bearer token-alice"},
        )
        assert response.status_code == 200

    def test_delete_ml_engineer_denied(self):
        response = client.delete(
            "/api/patients/test-id",
            headers={"Authorization": "Bearer token-bob"},
        )
        assert response.status_code == 403

    def test_missing_token_401(self):
        response = client.get("/api/patients/raw")
        assert response.status_code == 401
