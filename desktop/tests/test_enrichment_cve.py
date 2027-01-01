import pytest
import json
from io import StringIO
from urllib.error import URLError
from core import enrichment_cve
from core.enrichment_cve import (
    extract_cve_ids,
    extract_cve_candidates,
    extract_cvss,
    lookup_cve,
    format_cve_context,
    format_cve_evidence,
    format_abstention_reply
)

#Test CVE regression
def test_extract_valid_cves():
    result = extract_cve_ids(
        "Compare CVE-2021-44228 and CVE-2024-3094"
    )

    assert result == [
        "CVE-2021-44228",
        "CVE-2024-3094"
    ]


def test_duplicate_cve_removal():
    result = extract_cve_ids(
        "CVE-2021-44228 and cve-2021-44228"
    )

    assert result == ["CVE-2021-44228"]


def test_malformed_cve_detection():
    result = extract_cve_candidates("CVE-2024-XYZ")

    assert result == ["CVE-2024-XYZ"]


def test_invalid_cve_lookup():
    result = lookup_cve("CVE-2024-XYZ")

    assert result["status"] == "invalid"


def test_missing_cvss():
    assert extract_cvss({}) == []


def test_empty_cve_context():
    assert format_cve_context([]) == ""


def test_empty_evidence():
    assert format_cve_evidence([]) == ""


def test_empty_abstention():
    assert format_abstention_reply([]) == ""


def test_unverified_cve_abstention():
    records = [{
        "id": "CVE-2099-12345",
        "status": "not_found"
    }]

    reply = format_abstention_reply(records)

    assert "could not be found" in reply
    assert "No vulnerability details" in reply


def test_verified_cve_does_not_abstain():
    records = [{
        "id": "CVE-2021-44228",
        "status": "found"
    }]

    assert format_abstention_reply(records) == ""

#Test cache regression
def test_cve_cache(monkeypatch):
    from core import enrichment_cve

    monkeypatch.setattr(
        enrichment_cve, "CVE_CACHE", {}
    )

    calls = []

    def mock_nvd_lookup(cve_id):
        calls.append(cve_id)
        return {
            "id": cve_id,
            "status": "found"
        }

    monkeypatch.setattr(
        enrichment_cve,
        "lookup_cve_nvd",
        mock_nvd_lookup
    )

    enrichment_cve.lookup_cve("CVE-2021-44228")
    enrichment_cve.lookup_cve("CVE-2021-44228")

    assert len(calls) == 1

#Test API response
def test_nvd_successful_response(monkeypatch):

    response = {
        "vulnerabilities": [{
            "cve": {
                "id": "CVE-2021-44228",
                "descriptions": [{
                    "lang": "en",
                    "value": "Example test vulnerability"
                }]
            }
        }]
    }

    monkeypatch.setattr(
        enrichment_cve,
        "urlopen",
        lambda *args, **kwargs:
            StringIO(json.dumps(response))
    )

    monkeypatch.setattr(
        enrichment_cve, "CVE_CACHE", {}
    )

    result = enrichment_cve.lookup_cve(
        "CVE-2021-44228"
    )

    assert result["status"] == "found"
    assert result["description"] == "Example test vulnerability"

def test_nvd_connection_failure(monkeypatch):
    def mock_failure(*args, **kwargs):
        raise URLError("Connection failed")

    monkeypatch.setattr(
        enrichment_cve, "urlopen", mock_failure
    )

    monkeypatch.setattr(
        enrichment_cve, "CVE_CACHE", {}
    )

    result = enrichment_cve.lookup_cve(
        "CVE-2021-44228"
    )

    assert result["status"] == "unavailable"
    assert enrichment_cve.CVE_CACHE == {}

#Test abstention bypasses AI
@pytest.mark.parametrize(
    "endpoint", ["/chat", "/chat/stream"]
)
def test_abstention_bypasses_generation(
    monkeypatch, endpoint
):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from core.routers import chat as chat_router

    async def mock_collect(message):
        return [{
            "id": "CVE-2024-XYZ",
            "status": "invalid"
        }]

    async def mock_condense(*args):
        return "What is CVE-2024-XYZ?"

    async def mock_persist(*args):
        pass

    def unexpected_generation(*args, **kwargs):
        pytest.fail("AI generation should be bypassed")

    monkeypatch.setattr(
        chat_router, "collect_cve_records", mock_collect
    )

    monkeypatch.setattr(
        chat_router, "condense_query", mock_condense
    )

    monkeypatch.setattr(
        chat_router, "_persist_turn", mock_persist
    )

    monkeypatch.setattr(
        chat_router.store,
        "get_engagement",
        lambda x: {"id": x}
    )

    monkeypatch.setattr(
        chat_router, "chat", unexpected_generation
    )

    monkeypatch.setattr(
        chat_router, "chat_stream", unexpected_generation
    )

    app = FastAPI()
    app.include_router(chat_router.router)

    with TestClient(app) as client:
        response = client.post(endpoint, json={
            "engagement_id": "test",
            "message": "What is CVE-2024-XYZ?"
        })

    assert response.status_code == 200

    if endpoint == "/chat":
        reply = response.json()["reply"]
    else:
        reply = response.text

    assert "not a valid CVE identifier" in reply
    assert reply.count("Retrieved NVD Evidence") == 1