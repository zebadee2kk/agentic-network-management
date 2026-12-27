from collections.abc import Iterator
from functools import partial

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from test_phase5_actions import proposal_request, seed_incident

from anm import execution_worker
from anm.auth import LocalAuthProvider, Principal
from anm.config import Settings, get_settings
from anm.db import Base, get_db
from anm.execution_models import ActionExecution, ExecutionBinding
from anm.main import app
from anm.models import Asset
from anm.policy_types import ActionPolicyDecision
from anm.services.capabilities import sync_builtin_capabilities
from anm.services.execution import (
    ExecutionPermissionError,
    create_execution,
    ensure_execution_control,
    execution_enabled,
    require_local_execution_opt_in,
    set_execution_enabled,
)
from anm.state import get_policy_client

URL = "/api/v1/execution-control"
DUMMY_TOKEN = "dummy-token-not-a-credential"
FORWARDING = "ANM_LOCAL_CREDENTIAL_FORWARDING_ALLOWED"


@pytest.fixture
def db() -> Iterator[Session]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        ensure_execution_control(session)
        session.commit()
        yield session


@pytest.fixture
def client(db: Session) -> Iterator[TestClient]:
    # Not entered as a context manager, so startup (NATS, OPA) does not run.
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app, base_url="http://localhost")
    app.dependency_overrides.clear()


def use_settings(**values: bool) -> None:
    app.dependency_overrides[get_settings] = lambda: Settings(_env_file=None, **values)


def test_local_caller_cannot_enable_execution_by_default(client: TestClient, db: Session) -> None:
    use_settings()
    response = client.put(URL, json={"enabled": True, "reason": "try it"})
    assert response.status_code == 403
    assert "ANM_LOCAL_EXECUTION_ALLOWED" in response.json()["detail"]
    assert execution_enabled(db)[0] is False


def test_local_caller_can_always_disable_execution(client: TestClient, db: Session) -> None:
    use_settings()
    set_execution_enabled(db, enabled=True, reason="left on earlier")
    db.commit()
    response = client.put(URL, json={"enabled": False, "reason": "stop"})
    assert response.status_code == 200
    assert execution_enabled(db)[0] is False


def test_opt_in_lets_a_local_caller_enable_execution(client: TestClient, db: Session) -> None:
    use_settings(local_execution_allowed=True)
    response = client.put(URL, json={"enabled": True, "reason": "lab"})
    assert response.status_code == 200
    assert execution_enabled(db)[0] is True


@pytest.mark.asyncio
async def test_dispatch_is_refused_even_if_execution_was_left_enabled(db: Session) -> None:
    settings = Settings(_env_file=None)
    set_execution_enabled(db, enabled=True, reason="left on earlier")
    with pytest.raises(ExecutionPermissionError, match="ANM_LOCAL_EXECUTION_ALLOWED"):
        await create_execution(
            db,
            None,
            principal=LocalAuthProvider(settings).authenticate(),
            settings=settings,
            policy=None,
        )


def test_other_identity_providers_do_not_need_the_opt_in() -> None:
    principal = Principal(subject="a", roles=("platform_admin",), provider="oidc")
    require_local_execution_opt_in(principal, Settings(_env_file=None))


class AllowPolicy:
    async def evaluate_action(self, input_document: dict) -> ActionPolicyDecision:
        del input_document
        return ActionPolicyDecision(
            decision="allow",
            reasons=["test_policy"],
            required_roles=[],
            source="opa",
            policy_version="test-policy-v1",
        )


class DummySecrets:
    async def read_kv_v2(self, reference: str) -> dict[str, str]:
        assert reference.startswith("openbao://")
        return {"token": DUMMY_TOKEN}


def create_binding(client: TestClient, asset: Asset, credential_id: str | None):
    return client.post(
        "/api/v1/execution-bindings",
        json={
            "asset_id": str(asset.id),
            "adapter": "reference_endpoint",
            "endpoint": "http://192.0.2.10",
            "credential_reference_id": credential_id,
        },
    )


def create_credential_reference(client: TestClient) -> str:
    response = client.post(
        "/api/v1/credential-references",
        json={"name": "any", "secret_ref": "openbao://secret/any"},
    )
    assert response.status_code == 201
    return response.json()["id"]


def test_local_caller_cannot_bind_a_credential_to_an_endpoint(
    client: TestClient, db: Session
) -> None:
    use_settings(local_execution_allowed=True)
    asset, _incident, _evidence_id = seed_incident(db)
    refused = create_binding(client, asset, create_credential_reference(client))
    assert refused.status_code == 403
    assert FORWARDING in refused.json()["detail"]
    assert db.scalars(select(ExecutionBinding)).all() == []
    assert create_binding(client, asset, None).status_code == 201


@pytest.mark.asyncio
async def test_opt_in_sends_the_token_and_turning_it_off_stops_dispatch(
    client: TestClient, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dummy token and in-process stub: shows the path that the setting guards."""
    seen: list[tuple[str, str | None]] = []

    def stub(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("Authorization")))
        return httpx.Response(200, json={"isolated": False})

    app.dependency_overrides[get_policy_client] = lambda: AllowPolicy()
    use_settings(local_execution_allowed=True, local_credential_forwarding_allowed=True)
    sync_builtin_capabilities(db)
    asset, incident, evidence_id = seed_incident(db)
    set_execution_enabled(db, enabled=True, reason="lab")
    db.commit()
    assert create_binding(client, asset, create_credential_reference(client)).status_code == 201
    proposal = client.post(
        "/api/v1/action-proposals",
        json=proposal_request(asset, incident, evidence_id).model_dump(mode="json"),
    )
    assert proposal.json()["state"] == "AUTHORIZED"
    url = f"/api/v1/action-proposals/{proposal.json()['id']}/dispatch"
    assert client.post(url).status_code == 200

    execution = db.scalar(select(ActionExecution))
    with monkeypatch.context() as patch:
        patch.setattr(execution_worker, "SessionLocal", lambda: Session(db.get_bind()))
        patch.setattr(
            httpx, "AsyncClient", partial(httpx.AsyncClient, transport=httpx.MockTransport(stub))
        )
        await execution_worker._execute_one(
            execution.id, policy=AllowPolicy(), secrets=DummySecrets()
        )
    assert seen
    assert set(seen) == {("192.0.2.10", f"Bearer {DUMMY_TOKEN}")}

    use_settings(local_execution_allowed=True)
    refused = client.post(url)
    assert refused.status_code == 403
    assert FORWARDING in refused.json()["detail"]
