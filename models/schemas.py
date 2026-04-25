from pydantic import BaseModel
from typing import List, Optional, Any


# ─────────────────────────────────────
# REQUEST MODELS
# What Node.js sends TO your FastAPI
# ─────────────────────────────────────

class TenantRequest(BaseModel):
    """
    Every MDCA endpoint receives this.
    Node.js sends the customer's Tenant ID.
    """
    tenant_id: str

    class Config:
        json_schema_extra = {
            "example": {
                "tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47"
            }
        }


# ─────────────────────────────────────
# RESPONSE MODELS
# What your FastAPI returns TO Node.js
# ─────────────────────────────────────

class PolicyFinding(BaseModel):
    """Single finding from one MDCA policy."""
    policy: str
    finding: str
    severity: str           # Critical / High / Medium / Low
    licence_needed: str
    status: str             # Missing / Active / Partial


class MDCAReportResponse(BaseModel):
    """
    Full MDCA Security Assessment Report.
    This is what the Report Agent generates
    and sends back to Node.js.
    """
    tenant_id: str
    overall_risk: str
    findings: List[PolicyFinding]
    recommendation: str
    mock_data: bool = False  # True until real Graph API connected
    status: str


class AppDiscoveryResponse(BaseModel):
    tenant_id: str
    total_apps: int
    unsanctioned_apps: int
    users_exposed: int
    shadow_it_apps: List[Any]
    severity: str
    finding: str
    licence_needed: str
    mock_data: bool = False
    status: str


class OAuthAppsResponse(BaseModel):
    tenant_id: str
    total_oauth_apps: int
    overprivileged_count: int
    high_permission_apps: List[Any]
    severity: str
    finding: str
    licence_needed: str
    mock_data: bool = False
    status: str


class ActivityLogsResponse(BaseModel):
    tenant_id: str
    total_alerts: int
    alerts: List[Any]
    severity: str
    finding: str
    licence_needed: str
    mock_data: bool = False
    status: str


class FilePolicyResponse(BaseModel):
    tenant_id: str
    total_violations: int
    confidential_files_exposed: int
    severity: str
    finding: str
    licence_needed: str
    mock_data: bool = False
    status: str


class SessionPolicyResponse(BaseModel):
    tenant_id: str
    session_policy_configured: bool
    real_time_protection: str
    severity: str
    finding: str
    licence_needed: str
    mock_data: bool = False
    status: str


class HealthResponse(BaseModel):
    status: str
    agent: str
    version: str
