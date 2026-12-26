import pandas as pd
import sqlite3
from datetime import datetime


# ATTACK TYPE CLASSIFICATION ENGINE

def classify_attack(row):

    duration = row["duration"]
    src = row["src_bytes"]
    dst = row["dst_bytes"]

    if duration > 500:
        return "Data Exfiltration Risk"

    if src > 20000:
        return "DDoS Attempt"

    if dst > 15000:
        return "Suspicious API Access"

    if duration < 5:
        return "Port Scan"

    if src < 200:
        return "Brute Force Login"

    return "Normal Activity"


# SEVERITY CLASSIFICATION + CONFIDENCE SCORE

def label_threats(predictions, scores):

    labels = []
    confidence_scores = []

    for p, score in zip(predictions, scores):

        confidence = abs(score)
        confidence_scores.append(round(confidence, 3))

        if p == -1:

            if score < -0.2:
                labels.append("Critical Threat")

            elif score < -0.1:
                labels.append("High Risk")

            else:
                labels.append("Medium Risk")

        else:

            labels.append("Low Risk")

    return labels, confidence_scores


# AUTOMATED RESPONSE ENGINE

def automated_response(label):

    if label == "Critical Threat":
        return "IP Blocked + Admin Alert Sent"

    if label == "High Risk":
        return "Admin Alert Sent"

    if label == "Medium Risk":
        return "Monitoring Enabled"

    return "No Action Required"


# SAFE SQLITE STORAGE ENGINE

def store_alerts(df):
    """
    Safely stores processed threat alerts into the SQLite database.
    Guarantees that historical data is NEVER overwritten or dropped.
    """
    df_to_store = df.copy()
    
    # Preserve existing timestamp if present, otherwise set current timestamp
    if "timestamp" not in df_to_store.columns or df_to_store["timestamp"].isnull().all():
        df_to_store["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    else:
        df_to_store["timestamp"] = df_to_store["timestamp"].astype(str)

    try:
        with sqlite3.connect("alerts.db") as conn:
            cursor = conn.cursor()
            
            # Check if table exists
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alert_history'")
            table_exists = cursor.fetchone() is not None
            
            if table_exists:
                # Synchronize any missing columns safely
                cursor.execute("PRAGMA table_info(alert_history)")
                existing_cols = {row[1] for row in cursor.fetchall()}
                for col in df_to_store.columns:
                    if col not in existing_cols:
                        safe_col = col.replace('"', '""')
                        cursor.execute(f'ALTER TABLE alert_history ADD COLUMN "{safe_col}" TEXT')

            df_to_store.to_sql(
                "alert_history",
                conn,
                if_exists="append",
                index=False
            )
    except sqlite3.Error as e:
        # Log error safely without destroying existing tables
        print(f"[ERROR] SQLite store_alerts failed: {e}")
    except Exception as e:
        print(f"[ERROR] Unexpected error in store_alerts: {e}")


# LOAD ALERT HISTORY WITH PERFORMANCE SAFEGUARD

def load_alert_history(limit=5000):
    """
    Loads latest alert records from the database.
    Enforces a default limit to prevent browser memory exhaustion on large datasets.
    """
    try:
        with sqlite3.connect("alerts.db") as conn:
            if limit:
                query = f"SELECT * FROM alert_history ORDER BY rowid DESC LIMIT {int(limit)}"
            else:
                query = "SELECT * FROM alert_history ORDER BY rowid DESC"
            history = pd.read_sql(query, conn)
    except Exception as e:
        print(f"[ERROR] Failed to load alert history: {e}")
        history = pd.DataFrame()

    return history


def get_total_alert_count():
    """Returns the total number of alerts recorded in the database."""
    try:
        with sqlite3.connect("alerts.db") as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM alert_history")
            res = cursor.fetchone()
            return res[0] if res else 0
    except Exception:
        return 0


# CSV REPORT EXPORT

def generate_report(data):

    return data.to_csv(index=False).encode("utf-8")


# ================= SOAR FIREWALL & INCIDENT LIFECYCLE =================

def init_soar_tables():
    """Initializes SOAR containment and incident triage tables in alerts.db."""
    try:
        with sqlite3.connect("alerts.db") as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS firewall_blocklist (
                    ip_address TEXT PRIMARY KEY,
                    reason TEXT,
                    blocked_by TEXT,
                    blocked_at TEXT,
                    status TEXT DEFAULT 'Active'
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incident_cases (
                    case_id TEXT PRIMARY KEY,
                    alert_index INTEGER,
                    ip_address TEXT,
                    attack_type TEXT,
                    severity TEXT,
                    status TEXT,
                    notes TEXT,
                    updated_by TEXT,
                    updated_at TEXT
                )
            """)
            conn.commit()
    except Exception as e:
        print(f"[ERROR] init_soar_tables failed: {e}")


def block_ip(ip, reason="Manual Analyst Containment", blocked_by="SOC Analyst"):
    """Adds or updates an IP in the active firewall blocklist."""
    init_soar_tables()
    try:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with sqlite3.connect("alerts.db") as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO firewall_blocklist (ip_address, reason, blocked_by, blocked_at, status)
                VALUES (?, ?, ?, ?, 'Active')
                ON CONFLICT(ip_address) DO UPDATE SET
                    reason=excluded.reason,
                    blocked_by=excluded.blocked_by,
                    blocked_at=excluded.blocked_at,
                    status='Active'
            """, (str(ip), reason, blocked_by, now))
            conn.commit()
            return True
    except Exception as e:
        print(f"[ERROR] block_ip failed: {e}")
        return False


def unblock_ip(ip):
    """Removes an IP from the active firewall blocklist."""
    init_soar_tables()
    try:
        with sqlite3.connect("alerts.db") as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM firewall_blocklist WHERE ip_address = ?", (str(ip),))
            conn.commit()
            return True
    except Exception as e:
        print(f"[ERROR] unblock_ip failed: {e}")
        return False


def is_ip_blocked(ip):
    """Checks whether an IP address is actively blocked at the firewall."""
    init_soar_tables()
    try:
        with sqlite3.connect("alerts.db") as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM firewall_blocklist WHERE ip_address = ? AND status = 'Active'", (str(ip),))
            return cursor.fetchone() is not None
    except Exception:
        return False


def get_blocked_ips():
    """Returns a DataFrame of all actively blocked IPs."""
    init_soar_tables()
    try:
        with sqlite3.connect("alerts.db") as conn:
            return pd.read_sql("SELECT * FROM firewall_blocklist WHERE status = 'Active' ORDER BY blocked_at DESC", conn)
    except Exception:
        return pd.DataFrame()


def save_incident_case(alert_index, ip, attack_type, severity, status, notes, analyst="SOC Analyst"):
    """Saves incident investigation triage status and case notes."""
    init_soar_tables()
    try:
        case_id = f"CASE-{alert_index}-{str(ip).replace('.', '-')}"
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with sqlite3.connect("alerts.db") as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO incident_cases (case_id, alert_index, ip_address, attack_type, severity, status, notes, updated_by, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    status=excluded.status,
                    notes=excluded.notes,
                    updated_by=excluded.updated_by,
                    updated_at=excluded.updated_at
            """, (case_id, int(alert_index), str(ip), str(attack_type), str(severity), str(status), str(notes), str(analyst), now))
            conn.commit()
            return True
    except Exception as e:
        print(f"[ERROR] save_incident_case failed: {e}")
        return False


def get_incident_case(alert_index, ip):
    """Retrieves incident case notes and status for a given incident."""
    init_soar_tables()
    try:
        case_id = f"CASE-{alert_index}-{str(ip).replace('.', '-')}"
        with sqlite3.connect("alerts.db") as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT status, notes, updated_by, updated_at FROM incident_cases WHERE case_id = ?", (case_id,))
            row = cursor.fetchone()
            if row:
                return {
                    "status": row[0],
                    "notes": row[1],
                    "updated_by": row[2],
                    "updated_at": row[3]
                }
    except Exception:
        pass
    return None


# ================= MITRE ATT&CK FRAMEWORK ENGINE =================

MITRE_KNOWLEDGE_BASE = {
    "Brute Force Login": {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic": "Credential Access (TA0006)",
        "tactic_phase": "Execution & Initial Access",
        "description": "Adversaries repeatedly attempt authentication sequences against user or cloud IAM identities to discover valid login credentials.",
        "detection": "High failure count across short temporal windows, abnormal source IP clusters, and distributed authentication endpoints.",
        "playbook": [
            "1. Lock or rotate compromised IAM user access keys immediately.",
            "2. Enforce Multi-Factor Authentication (MFA) on all cloud administrator accounts.",
            "3. Block offending source IP at CloudFront / AWS WAF.",
            "4. Review CloudTrail logs for unauthorized sts:GetSessionToken calls."
        ],
        "url": "https://attack.mitre.org/techniques/T1110/001/"
    },
    "Port Scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery (TA0007)",
        "tactic_phase": "Reconnaissance",
        "description": "Adversaries probe host interfaces and cloud security groups to identify listening services, open ports, and vulnerable remote entry points.",
        "detection": "Rapid sequence of short TCP SYN/UDP connections with minimal payload volume across diverse destination ports.",
        "playbook": [
            "1. Inspect target EC2 Security Groups and verify no unrestricted 0.0.0.0/0 ingress on ports 22/3389.",
            "2. Block source IP at VPC Network ACL (NACL) level.",
            "3. Enable AWS GuardDuty / VPC Flow Logs port scan detection.",
            "4. Verify host patch levels for exposed listening services."
        ],
        "url": "https://attack.mitre.org/techniques/T1046/"
    },
    "DDoS Attempt": {
        "technique_id": "T1498.001",
        "technique_name": "Network Denial of Service: Direct Flood",
        "tactic": "Impact (TA0040)",
        "tactic_phase": "Service Disruption",
        "description": "Adversaries flood target cloud workloads or ingress gateways with massive source byte volume to exhaust network bandwidth and compute pools.",
        "detection": "Sudden surges in inbound source bytes and high packet velocity directed at cloud ingress boundaries.",
        "playbook": [
            "1. Enable AWS Shield Advanced or Cloudflare DDoS protection.",
            "2. Implement rate-limiting rules on Application Load Balancer (ALB) via AWS WAF.",
            "3. Drop offending source IP range at edge border gateway.",
            "4. Scale backend compute resources to absorb residual traffic."
        ],
        "url": "https://attack.mitre.org/techniques/T1498/001/"
    },
    "Data Exfiltration Risk": {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration (TA0010)",
        "tactic_phase": "Actions on Objectives",
        "description": "Adversaries extract sensitive cloud storage objects or database dumps via sustained high-volume egress data transfers.",
        "detection": "Anomalous connection duration (>500s) combined with disproportionately large outbound destination byte transfer volume.",
        "playbook": [
            "1. Immediately isolate affected host/container by removing all egress Security Group rules.",
            "2. Revoke active IAM roles and invalidate active sessions.",
            "3. Inspect S3 bucket access logs and CloudTrail for bulk s3:GetObject events.",
            "4. Enable AWS Macie or VPC egress DLP filtering."
        ],
        "url": "https://attack.mitre.org/techniques/T1048/"
    },
    "Suspicious API Access": {
        "technique_id": "T1078.004",
        "technique_name": "Valid Accounts: Cloud Accounts",
        "tactic": "Defense Evasion / Initial Access (TA0005)",
        "tactic_phase": "Lateral Movement & Persistence",
        "description": "Adversaries leverage stolen cloud API tokens or assume high-privilege roles to query cloud infrastructure metadata and services.",
        "detection": "Unusual API call frequency, unauthorized role assumption calls (sts:AssumeRole), and access from foreign or hosting ASNs.",
        "playbook": [
            "1. Revoke and rotate the exposed AWS IAM Access Key ID / Secret Key.",
            "2. Apply SCP (Service Control Policy) denying API actions from non-whitelisted IP CIDRs.",
            "3. Terminate active IAM sessions using AWS CLI sts revoke-sessions.",
            "4. Audit CloudTrail for unauthorized resource creation or privilege escalations."
        ],
        "url": "https://attack.mitre.org/techniques/T1078/004/"
    }
}


def get_mitre_intel(attack_type):
    """Returns MITRE ATT&CK technique details and containment playbook."""
    return MITRE_KNOWLEDGE_BASE.get(attack_type, {
        "technique_id": "T1000",
        "technique_name": "Unclassified Network Anomaly",
        "tactic": "Initial Access / Execution",
        "tactic_phase": "Unknown",
        "description": "Network anomaly detected by Isolation Forest engine outside known attack baseline profiles.",
        "playbook": [
            "1. Analyze raw packet payload and flow logs.",
            "2. Correlate with concurrent host activity.",
            "3. Monitor source IP for subsequent suspicious patterns."
        ],
        "url": "https://attack.mitre.org/"
    })


# IOC INTELLIGENCE ENGINE

def investigate_ioc(ip, severity, attack_type, confidence):
    """Enriched IOC threat intelligence with GeoIP simulation and MITRE integration."""
    ip_str = str(ip)
    octets = [int(p) if p.isdigit() else 0 for p in ip_str.split(".")[:4]]
    first_octet = octets[0] if octets else 0

    # Deterministic GeoIP / ASN simulation for demo realism
    if first_octet in [45, 103, 185, 194]:
        reputation = "Known Malicious Bulletproof Hosting"
        country = "Russian Federation (RU)"
        asn = "AS49870 (Altex Data Corp)"
    elif first_octet in [182, 165, 209, 218]:
        reputation = "Suspicious Scanner / VPN Gateway"
        country = "Netherlands (NL)"
        asn = "AS14061 (DigitalOcean LLC)"
    elif first_octet in [10, 172, 192]:
        reputation = "Internal RFC-1918 Private Network"
        country = "Local Intranet"
        asn = "AS-INTERNAL"
    else:
        reputation = "External Untrusted IP"
        country = "United States (US)"
        asn = "AS15169 (Google Cloud)"

    blocked = is_ip_blocked(ip)
    if blocked:
        reputation += " [ACTIVELY CONTAINED AT FIREWALL]"

    if severity == "Critical Threat":
        recommendation = "🚨 Immediately block IP at firewall and execute cloud IAM containment playbook."
    elif severity == "High Risk":
        recommendation = "⚠️ Restrict ingress security groups, monitor active sessions, and review CloudTrail logs."
    elif severity == "Medium Risk":
        recommendation = "🟡 Enable enhanced logging on target service and monitor access frequency."
    else:
        recommendation = "🟢 Baseline normal activity. No immediate containment action required."

    explanation = f"""
Anomaly Likelihood: {confidence * 100:.1f}% Threat Index
Detected by Isolation Forest threat engine.
Target attack profile: {attack_type}.
Origin: {country} | ASN: {asn}
"""

    mitre_intel = get_mitre_intel(attack_type)

    return {
        "reputation": reputation,
        "country": country,
        "asn": asn,
        "is_blocked": blocked,
        "recommendation": recommendation,
        "explanation": explanation,
        "mitre": mitre_intel
    }