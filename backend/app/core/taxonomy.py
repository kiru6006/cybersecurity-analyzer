from enum import StrEnum


class SecurityDomain(StrEnum):
    PHYSICAL = "physical"
    NETWORK = "network"
    ENDPOINT = "endpoint"
    IAM = "iam"
    PAM = "pam"
    APPSEC = "appsec"
    API = "api"
    DATA = "data"
    CLOUD = "cloud"
    INFRA = "infra"
    CONTAINER_K8S = "container_k8s"
    DEVSECOPS = "devsecops"
    SUPPLY_CHAIN = "supply_chain"
    VULN_MGMT = "vuln_mgmt"
    SECOPS = "secops"
    THREAT_INTEL = "threat_intel"
    HUMAN = "human"
    AI_LLM = "ai_llm"
    OT_IOT = "ot_iot"
    GRC = "grc"


class Surface(StrEnum):
    USER = "user"
    IDENTITY = "identity"
    APPLICATION = "application"
    API = "api"
    ENDPOINT = "endpoint"
    NETWORK = "network"
    INFRASTRUCTURE = "infrastructure"
    CLOUD = "cloud"
    DATABASE = "database"
    CONTAINER = "container"
    SUPPLY_CHAIN = "supply_chain"
    INSIDER = "insider"
    AI = "ai"
    PHYSICAL = "physical"
    OT_IOT = "ot_iot"


class ThreatOrigin(StrEnum):
    EXTERNAL = "external"
    INTERNAL = "internal"
    THIRD_PARTY = "third_party"
    CONFIG_FAILURE = "config_failure"
    SOFTWARE_WEAKNESS = "software_weakness"
    CONTROL_FAILURE = "control_failure"


class IssueType(StrEnum):
    VULNERABILITY = "vulnerability"
    MISCONFIGURATION = "misconfiguration"
    SECURITY_ALERT = "security_alert"
    INCIDENT = "incident"
    CONTROL_GAP = "control_gap"
    COMPLIANCE_VIOLATION = "compliance_violation"
    THREAT_INTEL = "threat_intel"
    RISK_EXCEPTION = "risk_exception"
    SECURITY_DEBT = "security_debt"
    DATA_BREACH = "data_breach"


class BusinessImpact(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScanCategory(StrEnum):
    NETWORK_SCANNING = "network_scanning"
    INFRA_SCANNING = "infra_scanning"
    SAST = "sast"
    DAST = "dast"
    SCA = "sca"
    SECRET_SCANNING = "secret_scanning"
    CONTAINER_SCANNING = "container_scanning"
    CSPM = "cspm"
    IAC_SCANNING = "iac_scanning"
    ENDPOINT_MONITORING = "endpoint_monitoring"
    NETWORK_THREAT = "network_threat"
    IDENTITY_ASSESSMENT = "identity_assessment"
    PAM_ASSESSMENT = "pam_assessment"
    DATA_SECURITY = "data_security"
    API_TESTING = "api_testing"
    AI_SECURITY = "ai_security"
    COMPLIANCE_ASSESSMENT = "compliance_assessment"
    MANUAL_ASSESSMENT = "manual_assessment"


class LifecycleStage(StrEnum):
    NEW = "new"
    TRIAGED = "triaged"
    ASSIGNED = "assigned"
    IN_REMEDIATION = "in_remediation"
    PENDING_VERIFICATION = "pending_verification"
    CLOSED = "closed"
    ACCEPTED = "accepted"
    REOPENED = "reopened"


class RoleSlug(StrEnum):
    CISO = "ciso"
    SOC_ANALYST = "soc_analyst"
    APPSEC_ENGINEER = "appsec_engineer"
    CLOUD_DEVSECOPS = "cloud_devsecops"
    IAM_ADMIN = "iam_admin"
    GRC_DPO = "grc_dpo"
    BUSINESS_OWNER = "business_owner"
    PLATFORM_ADMIN = "platform_admin"
