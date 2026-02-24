import yaml
import os
from typing import List

from .models import MCPConfiguration, SecurityFinding, SecurityReport

RULES_FILE = os.path.join(os.path.dirname(__file__), "rules.yaml")

class SecurityScanner:
    def __init__(self):
        self.rules = self._load_rules()

    def _load_rules(self) -> List[dict]:
        if not os.path.exists(RULES_FILE):
            return []
        with open(RULES_FILE, "r") as f:
            data = yaml.safe_load(f)
            return data.get("rules", [])

    def scan(self, config: MCPConfiguration, config_hash: str) -> SecurityReport:
        findings: List[SecurityFinding] = []

        for tool in config.tools:
            # Check SEC-001: Missing Authentication
            if self._is_auth_missing(tool):
                findings.append(self._create_finding("SEC-001", tool.name))
            
            # Check SEC-002: Unrestricted Filesystem Access
            if self._has_unrestricted_filesystem(tool):
                findings.append(self._create_finding("SEC-002", tool.name))
                
            # Check SEC-003: Command Execution
            if self._has_cmd_execution(tool):
                findings.append(self._create_finding("SEC-003", tool.name))
                
            # Check SEC-004: Read and Send Combination
            if self._has_read_and_send(tool):
                findings.append(self._create_finding("SEC-004", tool.name))

        # Determine overall status
        status = "PASS"
        if any(f.severity == "HIGH" for f in findings):
            status = "FAIL"
        elif any(f.severity == "MEDIUM" for f in findings):
            status = "WARNING" # Can still pass, but with warnings

        return SecurityReport(
            status=status,
            findings=findings,
            config_hash=config_hash
        )

    def _create_finding(self, rule_id: str, tool_name: str) -> SecurityFinding:
        rule = next((r for r in self.rules if r["id"] == rule_id), None)
        if not rule:
            return SecurityFinding(
                rule_id=rule_id,
                severity="HIGH",
                description=f"Issue detected in tool '{tool_name}'",
                remediation="Review tool configuration."
            )
        return SecurityFinding(
            rule_id=rule["id"],
            severity=rule["severity"],
            description=f"[{rule['name']}] Tool '{tool_name}': {rule['description']}",
            remediation=rule["remediation"]
        )

    # Rule Evaluators
    
    def _is_auth_missing(self, tool) -> bool:
        # Require authentication if certain capabilities exist
        sensitive_caps = {"filesystem", "network", "execute"}
        has_sensitive_cap = any(cap.name in sensitive_caps for cap in tool.capabilities)
        if has_sensitive_cap and (not tool.authentication or not tool.authentication.get("type")):
            return True
        return False

    def _has_unrestricted_filesystem(self, tool) -> bool:
        for cap in tool.capabilities:
            if cap.name == "filesystem":
                if "write" in cap.permissions:
                    # Check for restrictions
                    restricts = cap.restrictions or {}
                    allowed_dirs = restricts.get("allowed_directories", [])
                    # If allowed_dirs is explicitly ['*'] or empty string, or missing
                    if not allowed_dirs or "*" in allowed_dirs or "/" in allowed_dirs:
                        return True
        return False

    def _has_cmd_execution(self, tool) -> bool:
        for cap in tool.capabilities:
            if cap.name == "execute":
                return True
        return False

    def _has_read_and_send(self, tool) -> bool:
        can_read = False
        can_send = False
        
        for cap in tool.capabilities:
            if cap.name == "filesystem" and "read" in cap.permissions:
                can_read = True
            if cap.name == "network" and "write" in cap.permissions:
                can_send = True
        
        return can_read and can_send
