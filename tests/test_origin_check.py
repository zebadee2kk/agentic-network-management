import pytest
from fastapi.testclient import TestClient

from anm.origin_check import is_foreign_request

URL = "/api/v1/scopes"
LOCAL = "http://localhost:8080"


def post(client: TestClient, host: str = "localhost:8080", **headers: str) -> int:
    names = {"origin": "Origin", "site": "Sec-Fetch-Site"}
    sent = {names[key]: value for key, value in headers.items()} | {"Host": host}
    return client.post(URL, json={"name": "lab"}, headers=sent).status_code


def test_tools_that_send_neither_header_still_work(client: TestClient) -> None:
    assert post(client) == 201


@pytest.mark.parametrize(
    ("host", "headers"),
    [
        ("localhost:8080", {"origin": LOCAL, "site": "same-origin"}),
        ("localhost:8080", {"origin": LOCAL}),
        ("localhost:8080", {"site": "none"}),
        ("127.0.0.1:8080", {"origin": "http://127.0.0.1:8080", "site": "same-origin"}),
        ("[::1]:8080", {"origin": "http://[::1]:8080", "site": "same-origin"}),
        # The configured UI origin is trusted even when the API is on another origin.
        ("127.0.0.1:8000", {"origin": LOCAL, "site": "cross-site"}),
    ],
)
def test_the_platforms_own_pages_are_accepted(
    client: TestClient, host: str, headers: dict[str, str]
) -> None:
    assert post(client, host, **headers) == 201


@pytest.mark.parametrize(
    "headers",
    [
        {"origin": "https://other.example", "site": "cross-site"},
        {"origin": "https://other.example"},
        {"site": "cross-site"},
        {"site": "same-site"},
        {"origin": "http://localhost:3000", "site": "same-site"},
        {"origin": "http://localhost:3000"},
        {"origin": "http://localhost"},
        {"origin": "http://localhost:8080.other.example"},
        {"origin": "null"},
        {"origin": ""},
        {"origin": "http://["},
    ],
)
def test_requests_from_other_sites_are_refused(
    client: TestClient, headers: dict[str, str]
) -> None:
    assert post(client, **headers) == 403
    assert client.get(URL).json() == []


def test_a_post_without_a_body_is_refused_before_the_handler(client: TestClient) -> None:
    url = "/api/v1/telemetry/sources/00000000-0000-0000-0000-000000000000/poll"
    refused = client.post(url, headers={"Origin": "https://other.example"})
    assert refused.status_code == 403
    assert "another site" in refused.json()["detail"]


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_other_changing_methods_are_covered(client: TestClient, method: str) -> None:
    response = client.request(method, URL, headers={"Origin": "https://other.example"})
    assert response.status_code == 403


def test_reading_is_not_affected(client: TestClient) -> None:
    # A link from another site may open a page. CORS keeps that site from reading it.
    assert client.get(URL, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 200


def test_repeated_headers_are_refused() -> None:
    headers = [(b"host", b"localhost"), (b"origin", b"http://localhost")]
    assert not is_foreign_request({"headers": headers}, LOCAL)
    assert is_foreign_request({"headers": headers + headers[1:]}, LOCAL)
