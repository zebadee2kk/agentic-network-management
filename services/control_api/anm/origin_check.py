from urllib.parse import urlsplit

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SAME_SITE_VALUES = {"same-origin", "none"}


def _values(scope: Scope, name: bytes) -> list[str]:
    return [value.decode("latin-1").lower() for key, value in scope["headers"] if key == name]


def is_foreign_request(scope: Scope, trusted_origin: str) -> bool:
    """Tell whether a browser says that another site's page sent this request.

    Browsers set Origin and Sec-Fetch-Site themselves and page scripts cannot change
    them. Command line tools send neither, and those requests are not foreign.
    """
    origins = _values(scope, b"origin")
    fetch_sites = _values(scope, b"sec-fetch-site")
    if len(origins) > 1 or len(fetch_sites) > 1:
        return True
    # The configured UI may be on another origin; CORS already lets it in.
    if origins and origins[0] == trusted_origin.lower().rstrip("/"):
        return False
    # "same-site" is refused too: another port on localhost counts as the same site.
    if fetch_sites and fetch_sites[0] not in SAME_SITE_VALUES:
        return True
    if not origins:
        return False
    try:
        origin = urlsplit(origins[0])
    except ValueError:
        return True
    # This also refuses "null", which sandboxed pages and local files send.
    return origin.scheme not in {"http", "https"} or [origin.netloc] != _values(scope, b"host")


class SameOriginMiddleware:
    """Refuse a state-changing request that another site's page sent.

    CORS only stops such a page from reading the answer. A POST without a body, or with
    a plain form body, still reaches the handler, and local mode has no login to stop it.
    """

    def __init__(self, app: ASGIApp, trusted_origin: str) -> None:
        self.app = app
        self.trusted_origin = trusted_origin

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] == "http"
            and scope["method"] not in SAFE_METHODS
            and is_foreign_request(scope, self.trusted_origin)
        ):
            response = JSONResponse(
                {"detail": "request came from another site; see ANM_UI_ORIGIN"},
                status_code=403,
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
