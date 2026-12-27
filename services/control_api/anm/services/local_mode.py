from sqlalchemy.orm import Session

from anm.auth import Principal
from anm.config import Settings
from anm.services.audit import AuditService


class LocalModeRefusedError(PermissionError):
    pass


def require_credential_forwarding_opt_in(principal: Principal, settings: Settings) -> None:
    """Local auth has no login, so any caller could pair a stored credential with an
    address of their choice and have a worker send it there. Refuse unless someone who
    can edit the deployment environment has accepted that.
    """
    if principal.provider == "local" and not settings.local_credential_forwarding_allowed:
        raise LocalModeRefusedError(
            "sending stored credentials to a configured address is disabled while "
            "ANM_AUTH_MODE=local; set ANM_LOCAL_CREDENTIAL_FORWARDING_ALLOWED=true "
            "to accept the risk"
        )


def check_credential_forwarding(
    db: Session,
    *,
    principal: Principal,
    settings: Settings,
    action: str,
) -> None:
    """Apply the opt-in in a request handler and record a refusal.

    Call it before the handler changes anything, because a refusal commits the session.
    """
    try:
        require_credential_forwarding_opt_in(principal, settings)
    except LocalModeRefusedError as exc:
        AuditService.record(
            db,
            principal=principal,
            action=action,
            outcome="forbidden",
            details={"reason": str(exc)},
        )
        db.commit()
        raise
