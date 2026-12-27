"""Local mode must not send a stored credential to an address the caller supplies.

The token is a dummy and the upstream is an in-process stub; nothing leaves the test.
"""

import uuid
from collections.abc import Callable

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from anm.auth import Principal, get_principal
from anm.config import Settings
from anm.connectors import NetBoxConnector
from anm.main import app
from anm.models import AuditEvent, ConnectorInstance, DiscoveryRun, OutboxEvent
from anm.services import discovery
from anm.services.discovery import execute_discovery_run

DUMMY_TOKEN = "dummy-token-not-a-credential"
CALLER_ADDRESS = "http://192.0.2.10"
SETTING = "ANM_LOCAL_CREDENTIAL_FORWARDING_ALLOWED"


class DummySecrets:
    async def read_kv_v2(self, reference: str) -> dict[str, str]:
        assert reference.startswith("openbao://")
        return {"token": DUMMY_TOKEN}


def create_scope(client: TestClient) -> str:
    # The caller also chooses connector_cidrs, so that check does not protect local mode.
    response = client.post(
        "/api/v1/scopes",
        json={"name": "lab", "cidrs": ["192.0.2.0/24"], "connector_cidrs": ["192.0.2.0/24"]},
    )
    assert response.status_code == 201
    return response.json()["id"]


def create_connector(client: TestClient, scope_id: str, **extra: str) -> httpx.Response:
    return client.post(
        "/api/v1/connectors",
        json={
            "name": "lab",
            "connector_type": "netbox",
            "base_url": CALLER_ADDRESS,
            "scope_id": scope_id,
            **extra,
        },
    )


def count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model))


def queued_runs(db: Session) -> int:
    requested = OutboxEvent.subject == "discovery.run.requested"
    return db.scalar(select(func.count()).select_from(OutboxEvent).where(requested))


def test_the_setting_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SETTING, raising=False)
    assert Settings(_env_file=None).local_credential_forwarding_allowed is False


def test_local_caller_cannot_create_a_connector_with_a_credential(
    client: TestClient, db: Session
) -> None:
    response = create_connector(client, create_scope(client), secret_ref="openbao://secret/any")
    assert response.status_code == 403
    assert SETTING in response.json()["detail"]
    assert count(db, ConnectorInstance) == 0
    refused = db.scalars(select(AuditEvent).where(AuditEvent.outcome == "forbidden")).all()
    assert [event.action for event in refused] == ["connector.create"]


def test_local_caller_can_create_a_connector_without_a_credential(client: TestClient) -> None:
    assert create_connector(client, create_scope(client)).status_code == 201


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
        return httpx.Response(200, json={"count": 0, "next": None, "results": []})

    monkeypatch.setattr(
        discovery,
        "NetBoxConnector",
        lambda **kwargs: NetBoxConnector(**kwargs, transport=httpx.MockTransport(stub)),
    )

    use_settings(local_credential_forwarding_allowed=True)
    created = create_connector(client, create_scope(client), secret_ref="openbao://secret/any")
    assert created.status_code == 201
    body = {"connector_instance_id": created.json()["id"]}
    queued = client.post("/api/v1/discovery/runs", json=body)
    assert queued.status_code == 202
    run = db.get(DiscoveryRun, uuid.UUID(queued.json()["id"]))
    await execute_discovery_run(db, run, DummySecrets())
    # This is the path being guarded: the token reaches the address the caller chose.
    assert seen
    assert all(host == "192.0.2.10" and DUMMY_TOKEN in auth for host, auth in seen)

    use_settings()
    runs, messages = count(db, DiscoveryRun), queued_runs(db)
    refused = client.post("/api/v1/discovery/runs", json=body)
    assert refused.status_code == 403
    assert SETTING in refused.json()["detail"]
    assert (count(db, DiscoveryRun), queued_runs(db)) == (runs, messages)


def test_other_identity_providers_do_not_need_the_opt_in(client: TestClient) -> None:
    app.dependency_overrides[get_principal] = lambda: Principal(
        subject="a", roles=("platform_admin",), provider="oidc"
    )
    response = create_connector(client, create_scope(client), secret_ref="openbao://secret/any")
    assert response.status_code == 201
