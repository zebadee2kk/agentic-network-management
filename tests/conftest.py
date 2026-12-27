from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from anm.config import Settings, get_settings
from anm.db import Base, get_db
from anm.main import app

UseSettings = Callable[..., None]


@pytest.fixture
def db() -> Iterator[Session]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


@pytest.fixture
def client(db: Session) -> Iterator[TestClient]:
    """The real app with default settings, a local caller and an empty database."""
    # Not entered as a context manager, so startup (NATS, OPA) does not run.
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_settings] = lambda: Settings(_env_file=None)
    yield TestClient(app, base_url="http://localhost")
    app.dependency_overrides.clear()


@pytest.fixture
def use_settings(client: TestClient) -> UseSettings:
    del client

    def apply(**values: object) -> None:
        app.dependency_overrides[get_settings] = lambda: Settings(_env_file=None, **values)

    return apply
