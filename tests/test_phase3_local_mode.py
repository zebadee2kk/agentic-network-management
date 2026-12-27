"""The same local mode rule for Wazuh sources: dummy token, in-process stub."""

import uuid
from collections.abc import Callable

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from anm import telemetry_worker
from anm.connectors.wazuh import WazuhIndexerConnector
from anm.models import OutboxEvent
from anm.security_models import TelemetrySource

DUMMY_TOKEN = "dummy-token-not-a-credential"
SETTING = "ANM_LOCAL_CREDENTIAL_FORWARDING_ALLOWED"


class DummySecrets:
    async def read_kv_v2(self, reference: str) -> dict[str, str]:
        assert reference.startswith("openbao://")
        return {"token": DUMMY_TOKEN}


def create_wazuh_source(client: TestClient) -> httpx.Response:
    scope = client.post(
        "/api/v1/scopes", json={"name": "lab", "connector_cidrs": ["192.0.2.0/24"]}
    )
    assert scope.status_code == 201
    return client.post(
        "/api/v1/telemetry/sources",
        json={
            "name": "lab",
            "source_type": "wazuh",
            "scope_id": scope.json()["id"],
            "base_url": "http://192.0.2.10",
            "secret_ref": "openbao://secret/any",
        },
    )


def queued_polls(db: Session) -> int:
    requested = OutboxEvent.subject == "telemetry.wazuh.poll_requested"
    return db.scalar(select(func.count()).select_from(OutboxEvent).where(requested))


def test_local_caller_cannot_create_a_wazuh_source(client: TestClient, db: Session) -> None:
    response = create_wazuh_source(client)
    assert response.status_code == 403
    assert SETTING in response.json()["detail"]
    assert db.scalar(select(func.count()).select_from(TelemetrySource)) == 0


def test_local_caller_can_create_a_push_source(client: TestClient) -> None:
    body = {"name": "sensor", "source_type": "suricata"}
    assert client.post("/api/v1/telemetry/sources", json=body).status_code == 201


@pytest.mark.asyncio
async def test_opt_in_sends_the_token_and_turning_it_off_stops_it(
    client: TestClient,
    db: Session,
    use_settings: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, str | None]] = []

    def stub(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("Authorization")))
        return httpx.Response(200, json={"hits": {"hits": []}})

    monkeypatch.setattr(telemetry_worker, "SessionLocal", lambda: Session(db.get_bind()))
    monkeypatch.setattr(
        telemetry_worker,
        "WazuhIndexerConnector",
        lambda **kwargs: WazuhIndexerConnector(**kwargs, transport=httpx.MockTransport(stub)),
    )

    use_settings(local_credential_forwarding_allowed=True)
    created = create_wazuh_source(client)
    assert created.status_code == 201
    url = f"/api/v1/telemetry/sources/{created.json()['id']}/poll"
    assert client.post(url).status_code == 202
    await telemetry_worker._process_source(uuid.UUID(created.json()["id"]), DummySecrets())
    assert seen == [("192.0.2.10", f"Bearer {DUMMY_TOKEN}")]

    use_settings()
    before = queued_polls(db)
    refused = client.post(url)
    assert refused.status_code == 403
    assert SETTING in refused.json()["detail"]
    assert queued_polls(db) == before
