from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ANM_",
        env_file=".env",
        extra="ignore",
        case_sensitive=False,
    )

    env: str = "development"
    log_level: str = "INFO"
    auth_mode: str = "local"
    local_principal: str = "local-admin"
    local_credential_forwarding_allowed: bool = False
    database_url: str = "postgresql+psycopg://anm:anm@postgres:5432/anm"
    nats_url: str = "nats://nats:4222"
    opa_url: str = "http://opa:8181"
    openbao_url: str = "http://openbao:8200"
    openbao_token_file: Path = Path("/run/secrets/openbao_token")
    ui_origin: str = "http://localhost:8080"
    # Comma-separated exact names, without ports. There is no wildcard.
    allowed_hosts: str = "localhost,127.0.0.1,[::1],control-api"
    schema_root: Path = Path("schemas")
    opa_timeout_seconds: float = Field(default=2.0, gt=0, le=10)
    dependency_timeout_seconds: float = Field(default=2.0, gt=0, le=10)

    # Level 2 remains the safe default: write proposals require human approval.
    autonomy_level: int = Field(default=2, ge=0, le=4)

    # Local auth gives every caller all roles, so execution stays off in that mode
    # unless the operator opts in here.
    local_execution_allowed: bool = False

    # A RUNNING execution left behind by a dead worker is never retried. After this
    # interval a replacement worker marks it AMBIGUOUS and requests verification.
    execution_stale_seconds: int = Field(default=300, ge=30, le=86400)

    # AI is optional and disabled by default. Monitoring and deterministic
    # incident/execution workflows must not depend on any model provider.
    ai_enabled: bool = False
    model_relay_url: str = "http://model-relay:8090"
    model_timeout_seconds: float = Field(default=45.0, gt=0, le=180)
    ai_max_evidence_events: int = Field(default=50, ge=1, le=250)
    ai_max_context_chars: int = Field(default=40000, ge=2000, le=200000)
    ai_local_provider_hosts: str = "ollama,litellm"

    @property
    def allowed_host_names(self) -> frozenset[str]:
        names = (name.strip().lower() for name in self.allowed_hosts.split(","))
        return frozenset(name for name in names if name)

    @property
    def is_production(self) -> bool:
        return self.env.lower() == "production"

    @property
    def local_provider_hosts(self) -> set[str]:
        return {
            item.strip().lower()
            for item in self.ai_local_provider_hosts.split(",")
            if item.strip()
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
