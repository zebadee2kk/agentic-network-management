"""Checks that need PostgreSQL, because SQLite ignores row locks.

Skipped unless ANM_TEST_POSTGRES_URL names a database, for example:

    docker run --rm -d --name anm-pg -e POSTGRES_PASSWORD=test \\
        -p 127.0.0.1:55432:5432 postgres:16-alpine
    export ANM_TEST_POSTGRES_URL=postgresql+psycopg://postgres:test@127.0.0.1:55432/postgres
    pytest -q tests/test_postgres.py
    docker stop anm-pg

The tests work in a new schema and drop it afterwards.
"""

import os
import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi import Request
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session
from test_phase5_actions import CapturingPolicy, proposal_request, seed_incident

from anm.auth import Principal, get_principal
from anm.config import get_settings
from anm.db import get_db
from anm.main import app
from anm.policy_types import ActionPolicyDecision
from anm.services.capabilities import sync_builtin_capabilities
from anm.state import get_policy_client

URL = os.environ.get("ANM_TEST_POSTGRES_URL", "")
ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(not URL, reason="ANM_TEST_POSTGRES_URL is not set")


@pytest.fixture
def engine(monkeypatch: pytest.MonkeyPatch) -> Iterator[Engine]:
    """A database built by the real migrations, in a schema of its own."""
    schema = f"anm_test_{uuid.uuid4().hex}"
    admin = create_engine(URL)
    with admin.begin() as connection:
        connection.execute(text(f"CREATE SCHEMA {schema}"))
    monkeypatch.setenv("PGOPTIONS", f"-c search_path={schema}")
    monkeypatch.setenv("ANM_DATABASE_URL", URL)
    get_settings.cache_clear()
    config = Config()
    config.set_main_option("script_location", str(ROOT / "migrations"))
    test_engine = create_engine(URL)
    try:
        command.upgrade(config, "head")
        yield test_engine
    finally:
        get_settings.cache_clear()
        test_engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        admin.dispose()


class PausingPolicy(CapturingPolicy):
    """Holds a revision open, in the middle of its transaction, until told to go on."""

    def __init__(self) -> None:
        super().__init__()
        self.reached = threading.Event()
        self.resume = threading.Event()

    async def evaluate_action(self, input_document: dict) -> ActionPolicyDecision:
        self.reached.set()
        assert self.resume.wait(20)
        return await super().evaluate_action(input_document)


def someone_waits_for_a_lock(engine: Engine) -> bool:
    query = text(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
        "AND wait_event_type = 'Lock' AND query LIKE '%action_proposals%FOR UPDATE%'"
    )
    with engine.connect() as connection:
        return connection.scalar(query) > 0


def test_an_approval_waits_for_a_revision_and_is_then_refused(engine: Engine) -> None:
    pausing = PausingPolicy()

    def sessions() -> Iterator[Session]:
        # The same options as anm.db.SessionLocal, with one session for each request.
        with Session(engine, autoflush=False, expire_on_commit=False) as session:
            yield session

    def principal(request: Request) -> Principal:
        return Principal(request.headers["X-Test-User"], ("platform_approver",), "test")

    def policy(request: Request) -> CapturingPolicy:
        return pausing if request.headers["X-Test-User"] == "cy" else CapturingPolicy()

    def send(user: str, method: str, url: str, body: dict | None = None) -> tuple[int, dict]:
        client = TestClient(app, base_url="http://localhost")
        response = client.request(method, url, json=body, headers={"X-Test-User": user})
        return response.status_code, response.json()

    with Session(engine) as db:
        sync_builtin_capabilities(db)
        asset, incident, evidence_id = seed_incident(db)
        request = proposal_request(asset, incident, evidence_id).model_dump(mode="json")

    app.dependency_overrides[get_db] = sessions
    app.dependency_overrides[get_principal] = principal
    app.dependency_overrides[get_policy_client] = policy
    try:
        status, proposal = send("ana", "POST", "/api/v1/action-proposals", request)
        assert status == 201
        url = f"/api/v1/action-proposals/{proposal['id']}"
        decision = {"decision": "approve", "proposal_digest": proposal["proposal_digest"]}
        with ThreadPoolExecutor(max_workers=2) as pool:
            try:
                revising = pool.submit(send, "cy", "POST", f"{url}/revise", {"reason": "New text."})
                assert pausing.reached.wait(20)
                approving = pool.submit(send, "ben", "POST", f"{url}/approvals", decision)
                deadline = time.monotonic() + 10
                waiting = False
                while not (waiting or approving.done()) and time.monotonic() < deadline:
                    waiting = someone_waits_for_a_lock(engine)
                    time.sleep(0.05)
                assert waiting, "the approval did not wait for the revision"
            finally:
                pausing.resume.set()
            assert revising.result(20)[0] == 200
            status, answer = approving.result(20)
        assert status == 409
        assert "changed after you read it" in answer["detail"]
        _, current = send("ben", "GET", url)
        assert (current["state"], current["revision"]) == ("AWAITING_APPROVAL", 2)
    finally:
        app.dependency_overrides.clear()
