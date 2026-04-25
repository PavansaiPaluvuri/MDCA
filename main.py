from fastapi import FastAPI, HTTPException
from models.schemas import (
    TenantRequest,
    HealthResponse,
    MDCAReportResponse,
    AppDiscoveryResponse,
    OAuthAppsResponse,
    ActivityLogsResponse,
    FilePolicyResponse,
    SessionPolicyResponse
)
from agents.mdca_agent import MDCAAgent

# ─────────────────────────────────────────────
# FastAPI App Setup
# ─────────────────────────────────────────────

app = FastAPI(
    title="REALISE — MDCA AI Agent",
    description="""
    AI Agent for Microsoft Defender for Cloud Apps (MDCA).
    Part of the REALISE Security Assessment Platform.

    This agent reads all 5 MDCA policy results via
    Microsoft Graph API and generates a structured
    Security Assessment Report.

    **5 Policies Covered:**
    - App Discovery (Shadow IT)
    - OAuth Apps (Overprivileged third-party apps)
    - Activity Logs (Suspicious user behaviour)
    - File Policy (Confidential file exposure)
    - Session Policy (Real-time protection status)
    """,
    version="1.0.0"
)

# Initialise the MDCA Agent
mdca_agent = MDCAAgent()


# ─────────────────────────────────────────────
# Endpoint 1 — Health Check
# First thing to test in Postman
# ─────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse)
def health_check():
    """
    Check if the MDCA Agent server is running.
    Node.js and deployment platforms ping this regularly.
    """
    return {
        "status": "healthy",
        "agent": "MDCA AI Agent",
        "version": "1.0.0"
    }


# ─────────────────────────────────────────────
# Endpoint 2 — Full MDCA Analysis
# Most important endpoint — runs all 5 policies
# ─────────────────────────────────────────────

@app.post("/mdca/analyse")
def run_full_analysis(request: TenantRequest):
    """
    **Main Endpoint** — Runs complete MDCA Security Assessment.

    Fetches and analyses all 5 MDCA policies:
    1. App Discovery
    2. OAuth Apps
    3. Activity Logs
    4. File Policy
    5. Session Policy

    Returns full Security Assessment Report to Node.js.

    **Postman Test:**
    Body: { "tenant_id": "your-tenant-id" }
    """
    if not request.tenant_id:
        raise HTTPException(
            status_code=400,
            detail="tenant_id is required"
        )

    try:
        report = mdca_agent.run_full_assessment(request.tenant_id)
        return report
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"MDCA analysis failed: {str(e)}"
        )


# ─────────────────────────────────────────────
# Endpoint 3 — App Discovery Only
# Shadow IT apps being used by employees
# ─────────────────────────────────────────────

@app.post("/mdca/app-discovery")
def app_discovery(request: TenantRequest):
    """
    Fetches App Discovery policy results.
    Finds shadow IT apps, risk scores, user exposure.

    **Postman Test:**
    Body: { "tenant_id": "your-tenant-id" }
    """
    if not request.tenant_id:
        raise HTTPException(status_code=400, detail="tenant_id is required")

    try:
        result = mdca_agent.analyse_app_discovery(request.tenant_id)
        raw = result["raw_data"]
        return {
            "tenant_id":        request.tenant_id,
            "total_apps":       raw.get("total_apps", 0),
            "unsanctioned_apps": raw.get("unsanctioned_apps", 0),
            "users_exposed":    raw.get("users_exposed", 0),
            "shadow_it_apps":   raw.get("shadow_it_apps", []),
            "severity":         result["severity"],
            "finding":          result["finding"],
            "licence_needed":   result["licence_needed"],
            "mock_data":        result["mock_data"],
            "status":           "success"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────
# Endpoint 4 — OAuth Apps Only
# Third party apps with risky permissions
# ─────────────────────────────────────────────

@app.post("/mdca/oauth-apps")
def oauth_apps(request: TenantRequest):
    """
    Fetches OAuth Apps policy results.
    Finds overprivileged third-party apps.

    **Postman Test:**
    Body: { "tenant_id": "your-tenant-id" }
    """
    if not request.tenant_id:
        raise HTTPException(status_code=400, detail="tenant_id is required")

    try:
        result = mdca_agent.analyse_oauth_apps(request.tenant_id)
        raw = result["raw_data"]
        return {
            "tenant_id":           request.tenant_id,
            "total_oauth_apps":    raw.get("total_oauth_apps", 0),
            "overprivileged_count": raw.get("overprivileged_count", 0),
            "high_permission_apps": raw.get("high_permission_apps", []),
            "severity":            result["severity"],
            "finding":             result["finding"],
            "licence_needed":      result["licence_needed"],
            "mock_data":           result["mock_data"],
            "status":              "success"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────
# Endpoint 5 — Activity Logs Only
# Suspicious user behaviour detection
# ─────────────────────────────────────────────

@app.post("/mdca/activity-logs")
def activity_logs(request: TenantRequest):
    """
    Fetches Activity Logs policy results.
    Detects impossible travel, mass downloads, data exfiltration.

    **Postman Test:**
    Body: { "tenant_id": "your-tenant-id" }
    """
    if not request.tenant_id:
        raise HTTPException(status_code=400, detail="tenant_id is required")

    try:
        result = mdca_agent.analyse_activity_logs(request.tenant_id)
        raw = result["raw_data"]
        return {
            "tenant_id":      request.tenant_id,
            "total_alerts":   raw.get("total_alerts", 0),
            "alerts":         raw.get("alerts", []),
            "severity":       result["severity"],
            "finding":        result["finding"],
            "licence_needed": result["licence_needed"],
            "mock_data":      result["mock_data"],
            "status":         "success"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────
# Endpoint 6 — File Policy Only
# Confidential file exposure monitoring
# ─────────────────────────────────────────────

@app.post("/mdca/file-policy")
def file_policy(request: TenantRequest):
    """
    Fetches File Policy results.
    Finds confidential files shared externally or on personal storage.

    **Postman Test:**
    Body: { "tenant_id": "your-tenant-id" }
    """
    if not request.tenant_id:
        raise HTTPException(status_code=400, detail="tenant_id is required")

    try:
        result = mdca_agent.analyse_file_policy(request.tenant_id)
        raw = result["raw_data"]
        return {
            "tenant_id":                request.tenant_id,
            "total_violations":         raw.get("total_violations", 0),
            "confidential_files_exposed": raw.get("confidential_files_shared_externally", 0),
            "severity":                 result["severity"],
            "finding":                  result["finding"],
            "licence_needed":           result["licence_needed"],
            "mock_data":                result["mock_data"],
            "status":                   "success"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────
# Endpoint 7 — Session Policy Only
# Real-time protection status check
# ─────────────────────────────────────────────

@app.post("/mdca/session-policy")
def session_policy(request: TenantRequest):
    """
    Checks Session Policy configuration status.
    If not configured — no real-time blocking of risky actions.

    **Postman Test:**
    Body: { "tenant_id": "your-tenant-id" }
    """
    if not request.tenant_id:
        raise HTTPException(status_code=400, detail="tenant_id is required")

    try:
        result = mdca_agent.analyse_session_policy(request.tenant_id)
        raw = result["raw_data"]
        return {
            "tenant_id":                  request.tenant_id,
            "session_policy_configured":  raw.get("session_policy_configured", False),
            "real_time_protection":       raw.get("real_time_protection", "Not Active"),
            "severity":                   result["severity"],
            "finding":                    result["finding"],
            "licence_needed":             result["licence_needed"],
            "mock_data":                  result["mock_data"],
            "status":                     "success"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
