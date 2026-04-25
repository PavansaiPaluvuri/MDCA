import requests
from auth.microsoft_auth import get_graph_headers

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_BETA = "https://graph.microsoft.com/beta"


def fetch_app_discovery(tenant_id: str) -> dict:
    try:
        url = f"{GRAPH_BETA}/security/cloudAppSecurityProfiles"
        headers = get_graph_headers(tenant_id)
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            apps = response.json().get("value", [])
            return {"success": True, "mock": False, "total_apps": len(apps), "apps": apps}
        return _mock_app_discovery()
    except Exception:
        return _mock_app_discovery()


def fetch_oauth_apps(tenant_id: str) -> dict:
    try:
        url = f"{GRAPH_BETA}/security/cloudAppSecurityProfiles"
        headers = get_graph_headers(tenant_id)
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json().get("value", [])
            return {"success": True, "mock": False, "oauth_apps": data}
        return _mock_oauth_apps()
    except Exception:
        return _mock_oauth_apps()


def fetch_activity_logs(tenant_id: str) -> dict:
    try:
        url = f"{GRAPH_BASE}/security/alerts"
        headers = get_graph_headers(tenant_id)
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            alerts = response.json().get("value", [])
            return {"success": True, "mock": False, "alerts": alerts}
        return _mock_activity_logs()
    except Exception:
        return _mock_activity_logs()


def fetch_file_policy(tenant_id: str) -> dict:
    try:
        url = f"{GRAPH_BETA}/security/cloudAppSecurityProfiles"
        headers = get_graph_headers(tenant_id)
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json().get("value", [])
            return {"success": True, "mock": False, "file_violations": data}
        return _mock_file_policy()
    except Exception:
        return _mock_file_policy()


def fetch_session_policy(tenant_id: str) -> dict:
    try:
        url = f"{GRAPH_BETA}/security/cloudAppSecurityProfiles"
        headers = get_graph_headers(tenant_id)
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json().get("value", [])
            return {"success": True, "mock": False, "session_policies": data}
        return _mock_session_policy()
    except Exception:
        return _mock_session_policy()


# ── MOCK DATA ──────────────────────────────────────────────
# Used while Graph API credentials are being set up by team.
# mock: True flag tells Node.js this is test data.

def _mock_app_discovery() -> dict:
    return {
        "success": True, "mock": True,
        "total_apps": 247, "sanctioned_apps": 204, "unsanctioned_apps": 43,
        "shadow_it_apps": [
            {"name": "Personal Google Drive", "risk_score": 7, "users": 34},
            {"name": "ChatGPT", "risk_score": 6, "users": 28},
            {"name": "Dropbox Personal", "risk_score": 8, "users": 16}
        ],
        "users_exposed": 78
    }

def _mock_oauth_apps() -> dict:
    return {
        "success": True, "mock": True,
        "total_oauth_apps": 12, "overprivileged_count": 4,
        "high_permission_apps": [
            {"name": "SomeThirdPartyTool", "permission_level": "High",
             "access": "All emails and files", "users_affected": 34}
        ]
    }

def _mock_activity_logs() -> dict:
    return {
        "success": True, "mock": True, "total_alerts": 5,
        "alerts": [
            {"type": "Impossible Travel", "user": "john.doe@company.com",
             "detail": "Login from India and USA within 2 hours", "severity": "Critical"},
            {"type": "Mass Download", "user": "jane.smith@company.com",
             "detail": "500 files downloaded in 10 minutes", "severity": "High"}
        ]
    }

def _mock_file_policy() -> dict:
    return {
        "success": True, "mock": True,
        "total_violations": 89, "confidential_files_shared_externally": 89,
        "files_on_personal_storage": 12,
        "sample_violations": [
            {"file": "Q4_Financial_Report.xlsx", "label": "Confidential",
             "shared_with": "external@gmail.com", "severity": "High"}
        ]
    }

def _mock_session_policy() -> dict:
    return {
        "success": True, "mock": True,
        "session_policy_configured": False,
        "real_time_protection": "Not Active",
        "detail": "Session policy not configured. Risky user actions cannot be blocked in real time.",
        "severity": "Critical"
    }
