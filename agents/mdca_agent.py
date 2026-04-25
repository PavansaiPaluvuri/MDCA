from tools.graph_api_tools import (
    fetch_app_discovery,
    fetch_oauth_apps,
    fetch_activity_logs,
    fetch_file_policy,
    fetch_session_policy
)


class MDCAAgent:
    """
    MDCA AI Agent — Core Analysis Engine

    This agent:
    1. Fetches data from all 5 MDCA policies via Graph API
    2. Analyses each policy result
    3. Assigns severity levels
    4. Generates structured findings
    5. Returns full Security Assessment Report

    Note: LLM analysis will be added once Azure OpenAI
    credentials are confirmed by the team.
    Currently uses rule-based analysis logic.
    """

    def analyse_app_discovery(self, tenant_id: str) -> dict:
        """Fetch and analyse App Discovery policy."""
        raw = fetch_app_discovery(tenant_id)

        unsanctioned = raw.get("unsanctioned_apps", 0)
        users_exposed = raw.get("users_exposed", 0)

        # Determine severity based on findings
        if unsanctioned > 30:
            severity = "Critical"
        elif unsanctioned > 10:
            severity = "High"
        elif unsanctioned > 0:
            severity = "Medium"
        else:
            severity = "Low"

        return {
            "policy": "App Discovery",
            "raw_data": raw,
            "finding": f"{unsanctioned} shadow IT apps found. {users_exposed} users exposed.",
            "severity": severity,
            "licence_needed": "MDCA M365 E5",
            "status": "Missing",
            "mock_data": raw.get("mock", False)
        }

    def analyse_oauth_apps(self, tenant_id: str) -> dict:
        """Fetch and analyse OAuth Apps policy."""
        raw = fetch_oauth_apps(tenant_id)

        overprivileged = raw.get("overprivileged_count", 0)
        total = raw.get("total_oauth_apps", 0)

        if overprivileged > 5:
            severity = "Critical"
        elif overprivileged > 2:
            severity = "High"
        elif overprivileged > 0:
            severity = "Medium"
        else:
            severity = "Low"

        return {
            "policy": "OAuth Apps",
            "raw_data": raw,
            "finding": f"{total} third-party OAuth apps found. {overprivileged} overprivileged.",
            "severity": severity,
            "licence_needed": "MDCA M365 E5",
            "status": "Missing",
            "mock_data": raw.get("mock", False)
        }

    def analyse_activity_logs(self, tenant_id: str) -> dict:
        """Fetch and analyse Activity Logs policy."""
        raw = fetch_activity_logs(tenant_id)

        alerts = raw.get("alerts", [])
        total_alerts = raw.get("total_alerts", 0)

        # Check for critical alert types
        critical_types = ["Impossible Travel", "Data Exfiltration"]
        has_critical = any(
            a.get("type") in critical_types for a in alerts
        )

        severity = "Critical" if has_critical else (
            "High" if total_alerts > 3 else "Medium"
        )

        return {
            "policy": "Activity Logs",
            "raw_data": raw,
            "finding": f"{total_alerts} suspicious activity alerts detected.",
            "severity": severity,
            "licence_needed": "MDCA M365 E5",
            "status": "Missing",
            "mock_data": raw.get("mock", False)
        }

    def analyse_file_policy(self, tenant_id: str) -> dict:
        """Fetch and analyse File Policy."""
        raw = fetch_file_policy(tenant_id)

        violations = raw.get("total_violations", 0)
        external_shares = raw.get("confidential_files_shared_externally", 0)

        if external_shares > 50:
            severity = "Critical"
        elif external_shares > 20:
            severity = "High"
        elif external_shares > 0:
            severity = "Medium"
        else:
            severity = "Low"

        return {
            "policy": "File Policy",
            "raw_data": raw,
            "finding": f"{external_shares} confidential files shared externally.",
            "severity": severity,
            "licence_needed": "MDCA + MIP",
            "status": "Missing",
            "mock_data": raw.get("mock", False)
        }

    def analyse_session_policy(self, tenant_id: str) -> dict:
        """Fetch and analyse Session Policy."""
        raw = fetch_session_policy(tenant_id)

        configured = raw.get("session_policy_configured", False)

        severity = "Low" if configured else "Critical"
        finding = (
            "Session policy configured. Real-time protection active."
            if configured else
            "Session policy not configured. No real-time protection active."
        )
        status = "Active" if configured else "Missing"

        return {
            "policy": "Session Policy",
            "raw_data": raw,
            "finding": finding,
            "severity": severity,
            "licence_needed": "MDCA M365 E5",
            "status": status,
            "mock_data": raw.get("mock", False)
        }

    def run_full_assessment(self, tenant_id: str) -> dict:
        """
        Runs all 5 policy analyses and generates
        the complete MDCA Security Assessment Report.
        This is what POST /mdca/analyse calls.
        """
        print(f"🔍 Starting MDCA assessment for tenant: {tenant_id}")

        # Step 1 — Run all 5 policy analyses
        results = {
            "app_discovery":  self.analyse_app_discovery(tenant_id),
            "oauth_apps":     self.analyse_oauth_apps(tenant_id),
            "activity_logs":  self.analyse_activity_logs(tenant_id),
            "file_policy":    self.analyse_file_policy(tenant_id),
            "session_policy": self.analyse_session_policy(tenant_id),
        }

        # Step 2 — Build findings list
        findings = []
        for key, result in results.items():
            findings.append({
                "policy":         result["policy"],
                "finding":        result["finding"],
                "severity":       result["severity"],
                "licence_needed": result["licence_needed"],
                "status":         result["status"]
            })

        # Step 3 — Calculate overall risk
        severities = [r["severity"] for r in results.values()]
        if "Critical" in severities:
            overall_risk = "Critical"
        elif "High" in severities:
            overall_risk = "High"
        elif "Medium" in severities:
            overall_risk = "Medium"
        else:
            overall_risk = "Low"

        # Step 4 — Generate recommendation
        missing = [f for f in findings if f["status"] == "Missing"]
        recommendation = (
            f"Company has {len(missing)} unresolved MDCA security gaps. "
            f"Overall risk is {overall_risk}. "
            f"Recommended action: Purchase Microsoft 365 E5 Security licence "
            f"which includes full MDCA capabilities."
        ) if missing else (
            "All MDCA policies are active. Security posture is good."
        )

        is_mock = any(r.get("mock_data", False) for r in results.values())

        print(f"✅ MDCA assessment complete. Overall risk: {overall_risk}")

        return {
            "tenant_id":      tenant_id,
            "overall_risk":   overall_risk,
            "findings":       findings,
            "recommendation": recommendation,
            "mock_data":      is_mock,
            "status":         "success"
        }
