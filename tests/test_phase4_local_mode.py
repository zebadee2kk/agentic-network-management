"""The same local mode rule for model providers: dummy key, in-process stub."""

import socket
import uuid
from collections.abc import Callable
from functools import partial

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from anm import model_relay
from anm.ai_models import InvestigationRun, ModelProvider
from anm.security_models import Incident

DUMMY_KEY = "dummy-key-not-a-credential"
SETTING = "ANM_LOCAL_CREDENTIAL_FORWARDING_ALLOWED"


class DummySecrets:
    async def read_kv_v2(self, reference: str) -> dict[str, str]:
        assert reference.startswith("openbao://")
        return {"api_key": DUMMY_KEY}


def create_provider(client: TestClient, **changes: str) -> httpx.Response:
    body = {
        "name": "lab",
        "base_url": "https://models.example/v1",
        "model": "stub",
        "secret_ref": "openbao://secret/any",
    }
    return client.post("/api/v1/ai/providers", json=body | changes)


def count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model))


def test_local_caller_cannot_create_a_provider_with_a_credential(
    client: TestClient, db: Session
) -> None:
    response = create_provider(client)
    assert response.status_code == 403
    assert SETTING in response.json()["detail"]
    assert count(db, ModelProvider) == 0


def test_local_caller_can_create_a_provider_without_a_credential(client: TestClient) -> None:
    body = {
        "name": "isolated",
        "locality": "isolated_local",
        "base_url": "http://ollama:11434/v1",
        "model": "stub",
    }
    assert client.post("/api/v1/ai/providers", json=body).status_code == 201


@pytest.mark.asyncio
async def test_opt_in_sends_the_key_and_turning_it_off_stops_it(
    client: TestClient,
    db: Session,
    use_settings: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, str | None]] = []

    def stub(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("Authorization")))
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    use_settings(local_credential_forwarding_allowed=True, ai_enabled=True)
    created = create_provider(client)
    assert created.status_code == 201
    provider_id = created.json()["id"]

    with monkeypatch.context() as patch:
        patch.setattr(model_relay, "SessionLocal", lambda: Session(db.get_bind()))
        patch.setattr(model_relay, "secrets", DummySecrets())
        # Any public address passes the relay's check. Nothing connects to it.
        answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))]
        patch.setattr(model_relay.socket, "getaddrinfo", lambda *args: answer)
        patch.setattr(
            httpx, "AsyncClient", partial(httpx.AsyncClient, transport=httpx.MockTransport(stub))
        )
        await model_relay.generate(
            model_relay.RelayRequest(
                provider_id=uuid.UUID(provider_id),
                agent_role="supervisor",
                messages=[{"role": "user", "content": "hello"}],
                response_schema={},
            )
        )
    assert seen == [("models.example", f"Bearer {DUMMY_KEY}")]

    incident = Incident(title="t", severity=1, confidence=0.5, summary="s")
    db.add(incident)
    db.commit()
    url = f"/api/v1/incidents/{incident.id}/investigations"
    body = {"provider_id": provider_id}
    assert client.post(url, json=body).status_code == 202

    use_settings(ai_enabled=True)
    refused = client.post(url, json=body)
    assert refused.status_code == 403
    assert SETTING in refused.json()["detail"]
    assert count(db, InvestigationRun) == 1
