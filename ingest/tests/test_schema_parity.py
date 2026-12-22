# The JSON Schema and the Pydantic model must describe the same AuthEvent.

import json
from pathlib import Path
from typing import get_args

import jsonschema
import pytest
from bulwark_ingest.models import AuthEvent, Method, Outcome, Surface

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[2] / "schemas" / "auth_event.schema.json").read_text()
)

SAMPLES = [
    {
        "ts": "2026-12-22T10:00:00.000Z",
        "surface": "ssh",
        "src_ip": "172.30.0.10",
        "src_port": 5,
        "username": "root",
        "user_exists": True,
        "outcome": "failure",
        "method": "password",
        "target_host": "target-ssh",
        "raw": "Failed password for root from 172.30.0.10 port 5 ssh2",
    },
    {
        "ts": "2026-12-22T10:00:00.000Z",
        "surface": "api",
        "src_ip": "2001:db8::1",
        "src_port": None,
        "username": "x",
        "user_exists": False,
        "outcome": "invalid_user",
        "method": "password",
        "user_agent": None,
        "target_host": "target-web",
        "path": "/api/v1/auth/token",
    },
]


def test_same_fields():
    assert set(SCHEMA["properties"]) == set(AuthEvent.model_fields)


def test_same_required_fields():
    model_required = {n for n, f in AuthEvent.model_fields.items() if f.is_required()}
    assert set(SCHEMA["required"]) == model_required


@pytest.mark.parametrize(
    "field,literal", [("surface", Surface), ("outcome", Outcome), ("method", Method)]
)
def test_same_enums(field, literal):
    assert set(SCHEMA["properties"][field]["enum"]) == set(get_args(literal))


@pytest.mark.parametrize("sample", SAMPLES)
def test_samples_valid_in_both(sample):
    jsonschema.validate(sample, SCHEMA)
    AuthEvent.model_validate(sample)
