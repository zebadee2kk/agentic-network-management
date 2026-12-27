from collections.abc import Iterable

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


def host_name(header: str) -> str | None:
    """Return the lower-case name from a Host header, or None if it is malformed.

    An IPv6 literal keeps its brackets, so ``[::1]:8080`` becomes ``[::1]``.
    """
    if header.startswith("["):
        name, bracket, rest = header.partition("]")
        name += bracket
        if not bracket or (rest and not rest.startswith(":")):
            return None
        port = rest[1:] if rest else None
    else:
        name, colon, port_text = header.partition(":")
        port = port_text if colon else None
    if not name or (port is not None and not (port.isascii() and port.isdigit())):
        return None
    return name.lower()


class HostAllowListMiddleware:
    """Refuse any request whose Host header is not an expected name.

    Without this, a web page can point its own domain name at this computer (DNS
    rebinding) and the browser will treat the API as part of that page's site. Local
    mode has no login, so nothing else would stop it. Starlette's own
    TrustedHostMiddleware is not used because older releases cannot match ``[::1]``.
    """

    def __init__(self, app: ASGIApp, allowed_hosts: Iterable[str]) -> None:
        self.app = app
        self.allowed_hosts = frozenset(allowed_hosts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        headers = [value for key, value in scope["headers"] if key == b"host"]
        name = host_name(headers[0].decode("latin-1")) if len(headers) == 1 else None
        if name in self.allowed_hosts:
            await self.app(scope, receive, send)
            return
        response = JSONResponse(
            {"detail": "Host header is not allowed; see ANM_ALLOWED_HOSTS"},
            status_code=400,
        )
        await response(scope, receive, send)
