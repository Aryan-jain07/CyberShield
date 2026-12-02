import pytest
from httpx import ASGITransport, AsyncClient

from nlp_service import app as app_module


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_health_reports_model_unavailable(monkeypatch):
    monkeypatch.setattr(
        app_module,
        "_runtime",
        lambda: (_ for _ in ()).throw(FileNotFoundError("missing model")),
    )
    async with AsyncClient(
        transport=ASGITransport(app=app_module.app),
        base_url="http://test",
    ) as client:
        response = await client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "model_unavailable", "model_loaded": False}


@pytest.mark.anyio
async def test_classification_requires_model_and_valid_input(monkeypatch):
    monkeypatch.setattr(
        app_module,
        "_runtime",
        lambda: (_ for _ in ()).throw(FileNotFoundError("missing model")),
    )
    async with AsyncClient(
        transport=ASGITransport(app=app_module.app),
        base_url="http://test",
    ) as client:
        response = await client.post("/classify", json={
            "title": "Test incident",
            "description": "This is a test incident description.",
        })
        invalid = await client.post("/classify", json={"title": " ", "description": ""})
    assert response.status_code == 503
    assert "No trained incident classifier" in response.json()["detail"]
    assert invalid.status_code == 422


@pytest.mark.anyio
async def test_classification_returns_reviewable_prediction(monkeypatch):
    expected = {
        "predicted_category": "Phishing",
        "confidence": 0.42,
        "manual_review_required": True,
        "confidence_note": "Confirm or change the category before saving.",
        "extracted_keywords": ["credential", "email"],
        "suggested_severity": None,
        "severity_evidence": [],
        "severity_explanation": "No severity-specific evidence phrases matched.",
    }

    class FakeRuntime:
        def __getitem__(self, _key):
            return {}

    monkeypatch.setattr(app_module, "_runtime", lambda: FakeRuntime())
    monkeypatch.setattr(
        app_module,
        "predict_incident",
        lambda _title, _description, _runtime: expected,
    )
    async with AsyncClient(
        transport=ASGITransport(app=app_module.app),
        base_url="http://test",
    ) as client:
        response = await client.post("/classify", json={
            "title": "Suspicious message",
            "description": "An employee received a suspicious email message.",
        })
    assert response.status_code == 200
    assert response.json() == expected


@pytest.mark.anyio
async def test_classifier_token_is_checked_when_configured(monkeypatch):
    monkeypatch.setenv("NLP_SERVICE_TOKEN", "test-token")
    monkeypatch.setattr(app_module, "_runtime", lambda: {"metadata": {}})
    monkeypatch.setattr(
        app_module,
        "predict_incident",
        lambda _title, _description, _runtime: {"predicted_category": "Other"},
    )
    payload = {"title": "Incident", "description": "Incident description"}
    async with AsyncClient(
        transport=ASGITransport(app=app_module.app),
        base_url="http://test",
    ) as client:
        assert (await client.post("/classify", json=payload)).status_code == 401
        assert (await client.post(
            "/classify",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )).status_code == 200
