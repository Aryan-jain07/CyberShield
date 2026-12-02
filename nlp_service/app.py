import hmac
import os
from functools import lru_cache
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

from nlp_service.model import load_artifacts, predict_incident


class IncidentText(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: Annotated[str, Field(strict=True, min_length=1, max_length=200)]
    description: Annotated[str, Field(strict=True, min_length=1, max_length=10_000)]

    @field_validator("title", "description")
    @classmethod
    def reject_blank_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Incident text must not be blank.")
        return value


app = FastAPI(title="CyberShield Incident Classifier", version="1.0.0")


@lru_cache(maxsize=1)
def _runtime() -> dict[str, Any]:
    return load_artifacts()


def _authorize(authorization: str | None) -> None:
    expected = os.environ.get("NLP_SERVICE_TOKEN")
    if not expected:
        return
    supplied = authorization.removeprefix("Bearer ").strip() if authorization else ""
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Invalid classifier service token.")


@app.get("/health")
def health() -> dict[str, Any]:
    try:
        runtime = _runtime()
    except FileNotFoundError:
        return {"status": "model_unavailable", "model_loaded": False}
    return {
        "status": "ready",
        "model_loaded": True,
        "categories": runtime["metadata"]["categories"],
    }


@app.post("/classify")
def classify(
    incident: IncidentText,
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    _authorize(authorization)
    try:
        runtime = _runtime()
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="No trained incident classifier is installed.",
        ) from error
    return predict_incident(incident.title, incident.description, runtime)
