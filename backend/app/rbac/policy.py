from dataclasses import dataclass

from app.core.taxonomy import RoleSlug, SecurityDomain


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str
    email: str
    full_name: str
    role: str
    team_id: str | None


ROLE_DOMAIN_SCOPE: dict[str, set[str] | None] = {
    RoleSlug.CISO: None,
    RoleSlug.SOC_ANALYST: None,
    RoleSlug.GRC_DPO: None,
    RoleSlug.APPSEC_ENGINEER: {
        SecurityDomain.APPSEC,
        SecurityDomain.API,
        SecurityDomain.SUPPLY_CHAIN,
        SecurityDomain.DEVSECOPS,
        SecurityDomain.AI_LLM,
    },
    RoleSlug.CLOUD_DEVSECOPS: {
        SecurityDomain.CLOUD,
        SecurityDomain.INFRA,
        SecurityDomain.CONTAINER_K8S,
        SecurityDomain.NETWORK,
    },
    RoleSlug.IAM_ADMIN: {
        SecurityDomain.IAM,
        SecurityDomain.PAM,
        SecurityDomain.HUMAN,
    },
    RoleSlug.BUSINESS_OWNER: set(),  # scoped by team_id ownership
    RoleSlug.PLATFORM_ADMIN: set(),  # explicit DENY on findings
}

ROLE_ACTIONS: dict[str, set[str]] = {
    RoleSlug.CISO: {"findings:read", "approval:decide", "exception:approve", "audit:read", "metrics:read", "connectors:read"},
    RoleSlug.SOC_ANALYST: {"findings:read", "findings:triage", "findings:verify", "audit:read", "metrics:read", "connectors:read", "connectors:ingest"},
    RoleSlug.APPSEC_ENGINEER: {"findings:read", "findings:triage", "findings:verify", "audit:read", "metrics:read", "connectors:read", "connectors:ingest"},
    RoleSlug.CLOUD_DEVSECOPS: {"findings:read", "findings:triage", "findings:verify", "audit:read", "metrics:read", "connectors:read", "connectors:ingest"},
    RoleSlug.IAM_ADMIN: {"findings:read", "findings:triage", "findings:verify", "audit:read", "metrics:read", "connectors:read"},
    RoleSlug.GRC_DPO: {"findings:read", "exception:approve", "audit:read", "metrics:read", "connectors:read"},
    RoleSlug.BUSINESS_OWNER: {"findings:read", "approval:decide", "audit:read", "metrics:read"},
    RoleSlug.PLATFORM_ADMIN: {"tenant:admin", "audit:read", "connectors:read"},
}


def can_perform(principal: Principal, action: str) -> bool:
    return action in ROLE_ACTIONS.get(principal.role, set())


def can_view_finding(principal: Principal, *, resource_tenant_id: str, primary_domain: str, owner_team_id: str | None) -> bool:
    if principal.tenant_id != resource_tenant_id:
        return False
    if not can_perform(principal, "findings:read"):
        return False
    allowed_domains = ROLE_DOMAIN_SCOPE.get(principal.role)
    if allowed_domains is None:
        return True
    if principal.team_id and owner_team_id and principal.team_id == owner_team_id:
        return True
    return primary_domain in allowed_domains


def check_separation_of_duties(principal: Principal, *, requester_id: str) -> tuple[bool, str | None]:
    if principal.user_id == requester_id:
        return False, "Separation of Duties violation: requester cannot approve own request (BR-04)"
    return True, None
