import uuid
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from anm.config import get_settings
from anm.db import SessionLocal
from anm.host_check import HostAllowListMiddleware
from anm.origin_check import SameOriginMiddleware
from anm.phase2_routes import router as phase2_router
from anm.phase3_routes import router as phase3_router
from anm.phase4_routes import router as phase4_router
from anm.phase5_routes import router as phase5_router
from anm.phase6_routes import router as phase6_router
from anm.routes import router
from anm.services.capabilities import sync_builtin_capabilities
from anm.services.events import EventBus
from anm.services.execution import ensure_execution_control
from anm.services.policy import PolicyClient
from anm.services.secrets import OpenBaoClient


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    if settings.is_production and settings.auth_mode == "local":
        raise RuntimeError("ANM_AUTH_MODE=local is prohibited in production")

    # Capability manifests and the execution kill switch are source/control-plane
    # authority. Malformed executable artifacts intentionally fail startup.
    with SessionLocal() as db:
        sync_builtin_capabilities(db)
        ensure_execution_control(db)
        db.commit()

    app.state.policy_client = PolicyClient(settings)
    app.state.openbao_client = OpenBaoClient(settings)
    app.state.event_bus = EventBus(settings.nats_url, SessionLocal)

    # Keep the API live for diagnosis if NATS is unavailable; readiness remains failed.
    with suppress(Exception):
        await app.state.event_bus.start()

    yield

    if app.state.event_bus.connected:
        await app.state.event_bus.stop()


settings = get_settings()
app = FastAPI(
    title="Agentic Network Management",
    version="0.6.0",
    description="Policy-gated autonomous infrastructure and security operations control plane.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.ui_origin],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
)


@app.middleware("http")
async def correlation_id_middleware(request: Request, call_next):
    correlation_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    request.state.correlation_id = correlation_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = correlation_id
    return response


# The last one added runs first: Host, then Origin, then everything above.
app.add_middleware(SameOriginMiddleware, trusted_origin=settings.ui_origin)
app.add_middleware(HostAllowListMiddleware, allowed_hosts=settings.allowed_host_names)


app.include_router(router)
app.include_router(phase2_router)
app.include_router(phase3_router)
app.include_router(phase4_router)
app.include_router(phase5_router)
app.include_router(phase6_router)
