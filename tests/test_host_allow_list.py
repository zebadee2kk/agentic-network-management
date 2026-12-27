import pytest
from fastapi.testclient import TestClient

from anm.config import Settings
from anm.host_check import host_name
from anm.main import app

# Not entered as a context manager, so startup (NATS, OPA) does not run.
client = TestClient(app, base_url="http://localhost")


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "LOCALHOST:8080",
        "127.0.0.1:8000",
        "127.0.0.1:8080",
        "[::1]",
        "[::1]:8080",
        "control-api:8000",
    ],
)
def test_expected_hosts_are_served(host: str) -> None:
    assert client.get("/health/live", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "rebind.example",
        "rebind.example:8080",
        "localhost.rebind.example",
        "127.0.0.1.rebind.example",
        "localhost@rebind.example",
        "[::1].rebind.example",
        "[::1",
        "localhost:",
        "localhost:80a",
        "192.0.2.10:8080",
        "_",
        "",
    ],
)
def test_other_hosts_are_refused(host: str) -> None:
    for path in ("/health/live", "/api/v1/whoami", "/openapi.json"):
        response = client.get(path, headers={"Host": host})
        assert response.status_code == 400
        assert "ANM_ALLOWED_HOSTS" in response.json()["detail"]


def test_two_host_headers_are_refused() -> None:
    response = client.get("/health/live", headers=[("Host", "localhost"), ("Host", "localhost")])
    assert response.status_code == 400


def test_allowed_hosts_can_be_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANM_ALLOWED_HOSTS", " ANM.lab.example , localhost,")
    settings = Settings(_env_file=None)
    assert settings.allowed_host_names == {"anm.lab.example", "localhost"}
    monkeypatch.setenv("ANM_ALLOWED_HOSTS", "")
    assert Settings(_env_file=None).allowed_host_names == frozenset()


def test_host_name_keeps_ipv6_brackets() -> None:
    assert host_name("[::1]:8080") == "[::1]"
    assert host_name("::1") is None
