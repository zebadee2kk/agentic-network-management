from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from anm.auth import LocalAuthProvider, Principal
from anm.config import Settings, get_settings
from anm.db import Base, get_db
from anm.main import app
from anm.services.execution import (
    ExecutionPermissionError,
    create_execution,
    ensure_execution_control,
    execution_enabled,
    require_local_execution_opt_in,
    set_execution_enabled,
)

URL = "/api/v1/execution-control"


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
