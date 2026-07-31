"""
SaaS & SOC Control Plane Engine with Internal .cyber Encrypted Email & Corporate Hierarchy Inspector
"""

import json
from typing import Dict, List, Any

class CorporateStructure:
    """
    Defines the internal .cyber corporate domain hierarchy and encryption profiles.
    """
    DOMAINS = {
        "EXECUTIVE": "exec.corpsystems.cyber",
        "SECURITY_SOC": "ops.corpsystems.cyber",
        "ENGINEERING": "dev.corpsystems.cyber",
        "FINANCE": "finance.corpsystems.cyber",
        "INFRASTRUCTURE": "cloud.corpsystems.cyber"
    }

    KEY_PERSONNEL = {
        "ceo@exec.corpsystems.cyber": {"role": "CEO", "clearance": "TopSecret", "risk_weight": 2.5},
        "ciso@ops.corpsystems.cyber": {"role": "CISO", "clearance": "TopSecret", "risk_weight": 2.2},
        "soc-lead@ops.corpsystems.cyber": {"role": "SOC Tier 3 Lead", "clearance": "Secret", "risk_weight": 1.8},
        "dev-lead@dev.corpsystems.cyber": {"role": "Principal Engineer", "clearance": "Secret", "risk_weight": 1.5},
        "cfo@finance.corpsystems.cyber": {"role": "CFO", "clearance": "TopSecret", "risk_weight": 2.3},
        "devops-admin@cloud.corpsystems.cyber": {"role": "Global Cloud Admin", "clearance": "TopSecret", "risk_weight": 2.4}
    }

    @classmethod
    def inspect_email_header(cls, sender: str, recipient: str, encryption: str) -> Dict[str, Any]:
        sender_info = cls.KEY_PERSONNEL.get(sender, {"role": "Standard User", "clearance": "Internal", "risk_weight": 1.0})
        recipient_info = cls.KEY_PERSONNEL.get(recipient, {"role": "Standard User", "clearance": "Internal", "risk_weight": 1.0})
        
        is_internal_cyber = sender.endswith(".cyber") and recipient.endswith(".cyber")
        is_encrypted = encryption in ["PGP-RSA4096", "S/MIME-AES256"]

        anomaly = False
        if is_internal_cyber and not is_encrypted:
            anomaly = True # Policy requires all internal .cyber email to be PGP/SMIME encrypted

        return {
            "is_internal_cyber": is_internal_cyber,
            "sender_role": sender_info["role"],
            "recipient_role": recipient_info["role"],
            "max_risk_weight": max(sender_info["risk_weight"], recipient_info["risk_weight"]),
            "encryption_status": encryption,
            "encryption_policy_anomaly": anomaly
        }


class SaaSSOCControlPlane:
    """
    SOC Alert Triage, MITRE ATT&CK Mapping, and SOAR Automated Remediation Engine.
    """
    MITRE_MAPPING = {
        "Ransomware & Extortion": {"tactic": "Impact", "technique_id": "T1486", "technique_name": "Data Encrypted for Impact"},
        "Initial Access Brokerage & Stealer Logs": {"tactic": "Initial Access", "technique_id": "T1078", "technique_name": "Valid Accounts"},
        "Data Leaks & Source Code Exfiltration": {"tactic": "Exfiltration", "technique_id": "T1567", "technique_name": "Exfiltration to Web Service"},
        "SaaS Control Plane & Identity Abuse": {"tactic": "Persistence", "technique_id": "T1528", "technique_name": "Steal Application Access Token"},
        "Malware, RATs & Exploit Kits": {"tactic": "Execution", "technique_id": "T1059", "technique_name": "Command and Scripting Interpreter"},
        "Financial Crime & Fraud / Carding": {"tactic": "Resource Development", "technique_id": "T1586", "technique_name": "Compromised Accounts"},
        "Illicit Infrastructure & Cybercrime Services": {"tactic": "Resource Development", "technique_id": "T1583", "technique_name": "Acquire Infrastructure"},
        "Benign / Security Research Noise": {"tactic": "None", "technique_id": "N/A", "technique_name": "Benign Telemetry"}
    }

    SLA_TIMEFRAMES = {
        "P1 Critical": "< 15 Minutes (Immediate Automated Remediation)",
        "P2 High": "< 1 Hour (Tier 2 Escalation)",
        "P3 Medium": "< 4 Hours (Tier 1 Triage Queue)",
        "P4 Low": "< 24 Hours (Batch / Automated Archive)"
    }

    def __init__(self):
        self.remediation_log: List[Dict[str, Any]] = []
        self.feedback_store: List[Dict[str, Any]] = []

    def enrich_alert(self, prediction: str, risk_score: float, email_meta: Dict[str, Any] = None) -> Dict[str, Any]:
        mitre = self.MITRE_MAPPING.get(prediction, {"tactic": "Unknown", "technique_id": "T0000", "technique_name": "Custom Threat"})

        # Priority calculation
        if risk_score >= 0.85 or prediction in ["Ransomware & Extortion", "SaaS Control Plane & Identity Abuse"]:
            priority = "P1 Critical"
        elif risk_score >= 0.65:
            priority = "P2 High"
        elif risk_score >= 0.35:
            priority = "P3 Medium"
        else:
            priority = "P4 Low"

        # Check for executive target in internal .cyber email
        if email_meta and email_meta.get("max_risk_weight", 1.0) >= 2.0 and priority != "P4 Low":
            priority = "P1 Critical" # Elevate executive target threats

        return {
            "classification": prediction,
            "risk_score": round(risk_score, 4),
            "priority": priority,
            "sla": self.SLA_TIMEFRAMES[priority],
            "mitre_tactic": mitre["tactic"],
            "mitre_technique": f"{mitre['technique_id']} - {mitre['technique_name']}",
            "internal_cyber_metadata": email_meta or {}
        }

    def execute_soar_action(self, enriched_alert: Dict[str, Any], entity_id: str) -> Dict[str, Any]:
        """
        Executes automated mitigation actions for high-risk threats.
        """
        priority = enriched_alert["priority"]
        classification = enriched_alert["classification"]
        action_taken = []

        if priority in ["P1 Critical", "P2 High"]:
            if "SaaS" in classification or "Stealer" in classification:
                action_taken.append(f"SOAR: Revoked OAuth Refresh Tokens for entity {entity_id}")
                action_taken.append(f"SOAR: Terminated Okta IdP Active Sessions for entity {entity_id}")
            if "Ransomware" in classification or "Malware" in classification:
                action_taken.append(f"SOAR: Isolated DFIR Host / Quarantined IP {entity_id}")
            if enriched_alert.get("internal_cyber_metadata", {}).get("is_internal_cyber"):
                action_taken.append(f"SOAR: Quarantined .cyber Internal Mailbox {entity_id}")

        if not action_taken:
            action_taken.append("SOAR: Logged to SIEM for Analyst Triage Queue")

        record = {
            "entity_id": entity_id,
            "priority": priority,
            "classification": classification,
            "actions": action_taken
        }
        self.remediation_log.append(record)
        return record

    def record_analyst_feedback(self, alert_id: str, predicted_label: str, actual_label: str, analyst_id: str):
        """
        Active learning store for SOC Tier 1/2 analyst validation.
        """
        self.feedback_store.append({
            "alert_id": alert_id,
            "predicted_label": predicted_label,
            "actual_label": actual_label,
            "is_correct": predicted_label == actual_label,
            "analyst_id": analyst_id
        })


if __name__ == "__main__":
    cp = SaaSSOCControlPlane()
    meta = CorporateStructure.inspect_email_header("ceo@exec.corpsystems.cyber", "ciso@ops.corpsystems.cyber", "Unencrypted-Plaintext-Anomaly")
    alert = cp.enrich_alert("SaaS Control Plane & Identity Abuse", 0.92, meta)
    action = cp.execute_soar_action(alert, "ceo@exec.corpsystems.cyber")
    print("Enriched Alert Demo:")
    print(json.dumps(alert, indent=2))
    print("\nSOAR Action Demo:")
    print(json.dumps(action, indent=2))
