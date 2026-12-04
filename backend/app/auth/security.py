from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.core.config import settings
from app.core.db import current_tenant_ctx, get_db
from app.rbac.policy import Principal
from app.tenancy.models import Tenant, User

bearer_scheme = HTTPBearer(auto_error=False)


class TokenRequest(BaseModel):
    user_id: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: dict


def issue_access_token(user: User) -> tuple[str, int]:
    ttl_seconds = settings.jwt_ttl_minutes * 60
    now = datetime.now(UTC)
    payload = {
        "sub": user.id,
        "tenant_id": user.tenant_id,
        "email": user.email,
        "name": user.full_name,
        "role": user.role,
        "team_id": user.team_id,
        "iss": settings.jwt_issuer,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, ttl_seconds


def get_current_principal(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> Principal:
    if creds is None or not creds.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    try:
        claims = jwt.decode(
            creds.credentials,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid token: {exc}") from exc

    tenant_id = claims.get("tenant_id")
    if not tenant_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token missing tenant_id claim")

    current_tenant_ctx.set(tenant_id)
    return Principal(
        user_id=claims["sub"],
        tenant_id=tenant_id,
        email=claims["email"],
        full_name=claims["name"],
        role=claims["role"],
        team_id=claims.get("team_id"),
    )


def build_auth_router():
    from fastapi import APIRouter

    router = APIRouter(prefix="/auth", tags=["auth"])

    @router.get("/personas")
    def list_personas(db: Session = Depends(get_db)) -> list[dict]:
        tenants = {t.id: t.name for t in db.scalars(select(Tenant))}
        users = db.scalars(select(User).order_by(User.tenant_id, User.id)).all()
        return [
            {
                "id": u.id,
                "tenant_id": u.tenant_id,
                "tenant_name": tenants.get(u.tenant_id, u.tenant_id),
                "email": u.email,
                "full_name": u.full_name,
                "role": u.role,
                "team_id": u.team_id,
            }
            for u in users
        ]

    @router.post("/token", response_model=TokenResponse)
    def exchange_token(req: TokenRequest, db: Session = Depends(get_db)) -> TokenResponse:
        user = db.get(User, req.user_id)
        if user is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown persona user_id")
        current_tenant_ctx.set(user.tenant_id)
        token, ttl = issue_access_token(user)
        append_audit_event(
            db,
            tenant_id=user.tenant_id,
            actor_id=user.id,
            actor_role=user.role,
            action="auth.login",
            resource_type="session",
            resource_id=user.id,
            outcome="ALLOW",
            detail={"email": user.email, "mfa_verified": user.mfa_verified},
        )
        return TokenResponse(
            access_token=token,
            expires_in=ttl,
            user={
                "id": user.id,
                "tenant_id": user.tenant_id,
                "email": user.email,
                "full_name": user.full_name,
                "role": user.role,
                "team_id": user.team_id,
            },
        )

    @router.get("/me")
    def current_user_info(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        tenant = db.get(Tenant, principal.tenant_id)
        return {
            "user_id": principal.user_id,
            "tenant_id": principal.tenant_id,
            "tenant_name": tenant.name if tenant else principal.tenant_id,
            "residency_region": tenant.residency_region if tenant else settings.residency_region,
            "email": principal.email,
            "full_name": principal.full_name,
            "role": principal.role,
            "team_id": principal.team_id,
        }

    return router
