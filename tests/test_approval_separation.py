"""Nobody approves an action they requested or revised, under any login provider."""

import sqlite3
import uuid
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_phase5_actions import CapturingPolicy, proposal_request, seed_incident

from anm.action_models import ActionApproval
from anm.auth import Principal, get_principal
from anm.config import get_settings
from anm.main import app
from anm.services.capabilities import sync_builtin_capabilities
from anm.state import get_policy_client

ROOT = Path(__file__).resolve().parents[1]
PROVIDERS = ["local", "oidc", "test"]


def sign_in(subject: str, provider: str = "oidc") -> None:
    roles = ("platform_admin", "platform_approver")
    app.dependency_overrides[get_principal] = lambda: Principal(subject, roles, provider)


@pytest.fixture
def propose(client: TestClient, db: Session) -> Callable[[], str]:
    def create() -> str:
        sync_builtin_capabilities(db)
        asset, incident, evidence_id = seed_incident(db)
        app.dependency_overrides[get_policy_client] = lambda: CapturingPolicy()
        body = proposal_request(asset, incident, evidence_id).model_dump(mode="json")
        response = client.post("/api/v1/action-proposals", json=body)
        assert response.status_code == 201
        return f"/api/v1/action-proposals/{response.json()['id']}"

    return create


def decide(client: TestClient, url: str, decision: str = "approve") -> int:
    digest = client.get(url).json()["proposal_digest"]
    return decide_on(client, url, digest, decision).status_code


def decide_on(
    client: TestClient, url: str, digest: str, decision: str = "approve"
) -> httpx.Response:
    body = {"decision": decision, "proposal_digest": digest}
    return client.post(f"{url}/approvals", json=body)


def revise(client: TestClient, url: str, reason: str) -> dict:
    response = client.post(f"{url}/revise", json={"reason": reason})
    assert response.status_code == 200
    return response.json()


def own_in_queue(client: TestClient) -> bool:
    (item,) = client.get("/api/v1/action-proposals/approval-queue").json()
    return item["own_proposal"]


@pytest.mark.parametrize("provider", PROVIDERS)
def test_the_requester_cannot_approve_but_can_reject(
    client: TestClient, propose: Callable[[], str], provider: str
) -> None:
    sign_in("ana", provider)
    url = propose()
    assert own_in_queue(client) is True
    assert decide(client, url) == 403
    assert client.get(url).json()["state"] == "AWAITING_APPROVAL"
    assert decide(client, url, "reject") == 201


def test_someone_else_can_approve(client: TestClient, propose: Callable[[], str]) -> None:
    sign_in("ana")
    url = propose()
    sign_in("ben")
    assert own_in_queue(client) is False
    assert decide(client, url) == 201
    assert client.get(url).json()["state"] == "AUTHORIZED"


def test_a_reviser_cannot_approve_their_version_or_a_later_one(
    client: TestClient, propose: Callable[[], str]
) -> None:
    sign_in("ana")
    url = propose()
    sign_in("ben")
    revise(client, url, "Rewritten by ben.")
    assert own_in_queue(client) is True
    assert decide(client, url) == 403
    sign_in("cy")
    revise(client, url, "Rewritten by cy.")
    for author in ("ana", "ben", "cy"):
        sign_in(author)
        assert decide(client, url) == 403
    sign_in("dee")
    assert decide(client, url) == 201


def test_a_revision_is_recorded_and_cancels_earlier_approvals(
    client: TestClient, db: Session, propose: Callable[[], str]
) -> None:
    sign_in("ana")
    url = propose()
    first_digest = client.get(url).json()["proposal_digest"]
    sign_in("ben")
    assert decide(client, url) == 201
    sign_in("cy")
    result = revise(client, url, "Rewritten by cy.")
    assert result["approvals_invalidated"] == 1
    assert result["proposal"]["state"] == "AWAITING_APPROVAL"
    approval = db.scalars(select(ActionApproval)).one()
    assert (approval.valid, approval.invalidated_reason) == (False, "proposal_revised")

    (record,) = client.get(f"{url}/revisions").json()
    assert (record["revision"], record["reviser_provider"], record["reviser_id"]) == (
        2,
        "oidc",
        "cy",
    )
    assert record["previous_digest"] == first_digest
    assert record["proposal_digest"] == result["proposal"]["proposal_digest"]


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_a_decision_on_an_older_version_is_refused(
    client: TestClient, db: Session, propose: Callable[[], str], decision: str
) -> None:
    sign_in("ana")
    url = propose()
    read_by_ben = client.get(url).json()["proposal_digest"]
    sign_in("cy")
    revise(client, url, "Something ben has not read.")
    sign_in("ben")
    refused = decide_on(client, url, read_by_ben, decision)
    assert refused.status_code == 409
    assert "changed after you read it" in refused.json()["detail"]
    assert client.get(url).json()["state"] == "AWAITING_APPROVAL"
    assert db.scalars(select(ActionApproval)).all() == []


def test_a_decision_must_name_the_version(client: TestClient, propose: Callable[[], str]) -> None:
    sign_in("ana")
    url = propose()
    sign_in("ben")
    assert client.post(f"{url}/approvals", json={"decision": "approve"}).status_code == 422


def test_renaming_the_local_principal_does_not_make_a_second_person(
    client: TestClient, propose: Callable[[], str], use_settings: Callable[..., None]
) -> None:
    use_settings(local_principal="first-name")
    url = propose()
    use_settings(local_principal="second-name")
    assert client.get("/api/v1/whoami").json()["subject"] == "second-name"
    assert own_in_queue(client) is True
    assert decide(client, url) == 403


def test_the_same_id_from_another_provider_cannot_approve(
    client: TestClient, propose: Callable[[], str]
) -> None:
    sign_in("ana", "oidc")
    url = propose()
    sign_in("ana", "saml")
    assert decide(client, url) == 403


def test_migration_marks_existing_requesters_as_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "m.db"
    monkeypatch.setenv("ANM_DATABASE_URL", f"sqlite+pysqlite:///{path}")
    get_settings.cache_clear()
    config = Config()
    config.set_main_option("script_location", str(ROOT / "migrations"))
    try:
        command.upgrade(config, "0006_deterministic_execution")
        with sqlite3.connect(path) as raw:
            # Foreign keys are not enforced here, so one bare row is enough.
            columns = raw.execute("PRAGMA table_info(action_proposals)").fetchall()
            values = {
                name: 1 if kind in {"INTEGER", "FLOAT"} else "[]" for _, name, kind, *_ in columns
            }
            values |= {"id": uuid.uuid4().hex, "requester_id": "local-admin", "state": "PROPOSED"}
            marks = ",".join("?" * len(values))
            raw.execute(
                f"INSERT INTO action_proposals ({','.join(values)}) VALUES ({marks})",
                list(values.values()),
            )
        command.upgrade(config, "0007_proposal_contributors")
        with sqlite3.connect(path) as raw:
            query = "SELECT requester_id, requester_provider FROM action_proposals"
            assert raw.execute(query).fetchall() == [("local-admin", "local")]
            assert raw.execute("SELECT * FROM action_proposal_revisions").fetchall() == []
        command.downgrade(config, "0006_deterministic_execution")
        with sqlite3.connect(path) as raw:
            names = [row[1] for row in raw.execute("PRAGMA table_info(action_proposals)")]
            assert "requester_provider" not in names
            assert raw.execute("SELECT count(*) FROM action_proposals").fetchone() == (1,)
    finally:
        get_settings.cache_clear()
