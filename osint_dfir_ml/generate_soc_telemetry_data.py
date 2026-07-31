"""
Dataset Generator for OSINT, DFIR, Darkweb, SaaS Control Layer & Internal .cyber Email Telemetry
"""

import os
import random
import pandas as pd
import numpy as np

# Set fixed seed for reproducible ML benchmarking
random.seed(42)
np.random.seed(42)

CLASSES = [
    "Ransomware & Extortion",
    "Initial Access Brokerage & Stealer Logs",
    "Data Leaks & Source Code Exfiltration",
    "SaaS Control Plane & Identity Abuse",
    "Malware, RATs & Exploit Kits",
    "Financial Crime & Fraud / Carding",
    "Illicit Infrastructure & Cybercrime Services",
    "Benign / Security Research Noise"
]

ENCRYPTIONS = ["PGP-RSA4096", "S/MIME-AES256", "TLS-1.3", "Unencrypted-Plaintext-Anomaly"]

CYBER_EMAILS = [
    "ceo@exec.corpsystems.cyber",
    "ciso@ops.corpsystems.cyber",
    "soc-lead@ops.corpsystems.cyber",
    "dev-lead@dev.corpsystems.cyber",
    "cfo@finance.corpsystems.cyber",
    "devops-admin@cloud.corpsystems.cyber",
    "user102@dev.corpsystems.cyber",
    "analyst04@ops.corpsystems.cyber"
]

EXTERNAL_EMAILS = [
    "darknet_vendor_x@onion.tor",
    "leak_broker@breached.vc",
    "stealer_collector@telegram.bot",
    "researcher@security-labs.io",
    "phish-campaign@malicious-domain.net"
]

TEXT_TEMPLATES = {
    "Ransomware & Extortion": [
        "Selling full corporate network access + LockBit 3.0 ransomware deployment notes for target corpsystems.cyber.",
        "RaaS double extortion leak site entry published. 450GB internal database encrypted.",
        "Ransom note dropped in C:\\Windows\\System32\\README_RESTORE_FILES.txt."
    ],
    "Initial Access Brokerage & Stealer Logs": [
        "RedLine stealer log package containing 4,500 VPN/RDP session cookies for dev.corpsystems.cyber.",
        "Fresh Vidar infostealer logs with Okta SSO session tokens and chrome saved passwords.",
        "Access broker listing: Domain Admin credentials for Fortune 500 energy sector org."
    ],
    "Data Leaks & Source Code Exfiltration": [
        "Database dump: 1.2M user PII records leaked from darkweb forum paste.",
        "GitHub repository secret leak: AWS root keys and internal .cyber private key found in public commit.",
        "Source code exfiltration archive containing proprietary algorithmic trade engines."
    ],
    "SaaS Control Plane & Identity Abuse": [
        "Unusual OAuth app consent grant: High privilege scope mail.readwrite requested by unverified client.",
        "Okta IdP admin privilege escalation: Fastpass MFA device reset performed from anomalous IP.",
        "Microsoft 365 inbox auto-forwarding rule created targeting external exfiltration endpoint."
    ],
    "Malware, RATs & Exploit Kits": [
        "Selling FUD Crypter bypasses Windows Defender and SentinelOne. Cobalt Strike beacon payload.",
        "Zero-day N-day RCE exploit kit targeting unpatched VMware vCenter and Exchange servers.",
        "AsyncRAT C2 panel source code and executable payload compiled with obfuscator."
    ],
    "Financial Crime & Fraud / Carding": [
        "Fresh high limit fullz credit card dump with CVV and SSN info for sales.",
        "Bank drop accounts and Crypto Mixer tumbling service with low transaction fees.",
        "Carding shop database dump featuring 8,000 verified BIN credit cards."
    ],
    "Illicit Infrastructure & Cybercrime Services": [
        "Bulletproof hosting service: No DMCA takedowns, fast flux DNS, Tor hidden service setup.",
        "DDoS-for-hire booter service reaching 400 Gbps UDP/SYN amplification attacks.",
        "Phishing-as-a-Service kit with automated 2FA reverse proxy capture for M365."
    ],
    "Benign / Security Research Noise": [
        "Public threat intelligence report: Overview of recent APT29 campaign TTPs.",
        "Internal security research paper on PGP encryption standards across .cyber corporate email.",
        "Scheduled DFIR vulnerability scanner sweep completed cleanly across all subnets."
    ]
}

def generate_dataset(num_samples=2500, output_path="soc_master_telemetry.csv"):
    data = []
    
    for i in range(num_samples):
        cls = random.choice(CLASSES)
        text = random.choice(TEXT_TEMPLATES[cls])
        
        # Determine email context
        if random.random() < 0.4:
            sender = random.choice(CYBER_EMAILS)
            recipient = random.choice(CYBER_EMAILS)
            encryption = random.choice(ENCRYPTIONS)
        else:
            sender = random.choice(EXTERNAL_EMAILS)
            recipient = random.choice(CYBER_EMAILS)
            encryption = random.choice(["TLS-1.3", "Unencrypted-Plaintext-Anomaly"])

        # Numerical indicators based on class
        if cls in ["Ransomware & Extortion", "SaaS Control Plane & Identity Abuse", "Initial Access Brokerage & Stealer Logs"]:
            ip_rep = round(random.uniform(0.70, 0.99), 3)
            domain_entropy = round(random.uniform(3.8, 4.9), 2)
            oauth_scopes = random.randint(3, 12) if "SaaS" in cls else random.randint(0, 2)
            failed_logins = random.randint(5, 45)
            process_anomaly = round(random.uniform(0.65, 0.98), 3)
            priority = random.choice(["P1 Critical", "P2 High"])
        elif cls in ["Data Leaks & Source Code Exfiltration", "Malware, RATs & Exploit Kits"]:
            ip_rep = round(random.uniform(0.50, 0.85), 3)
            domain_entropy = round(random.uniform(3.2, 4.5), 2)
            oauth_scopes = random.randint(0, 4)
            failed_logins = random.randint(1, 15)
            process_anomaly = round(random.uniform(0.40, 0.85), 3)
            priority = random.choice(["P2 High", "P3 Medium"])
        elif cls == "Benign / Security Research Noise":
            ip_rep = round(random.uniform(0.01, 0.15), 3)
            domain_entropy = round(random.uniform(2.0, 3.1), 2)
            oauth_scopes = random.randint(0, 1)
            failed_logins = random.randint(0, 2)
            process_anomaly = round(random.uniform(0.01, 0.15), 3)
            priority = "P4 Low"
        else:
            ip_rep = round(random.uniform(0.30, 0.70), 3)
            domain_entropy = round(random.uniform(2.8, 4.0), 2)
            oauth_scopes = random.randint(0, 3)
            failed_logins = random.randint(1, 10)
            process_anomaly = round(random.uniform(0.20, 0.60), 3)
            priority = random.choice(["P3 Medium", "P4 Low"])

        source_type = random.choice([
            "Darkweb Forum", "Onion Marketplace", "DFIR Endpoint Log", 
            "SaaS Control Log", "M365 Audit Log", "Okta IdP", ".cyber Internal Mail"
        ])

        record = {
            "event_id": f"SOC-EVT-{10000 + i}",
            "timestamp": f"2026-07-31T{random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d}Z",
            "source_type": source_type,
            "sender_email": sender,
            "recipient_email": recipient,
            "encryption_type": encryption,
            "text_content": text,
            "domain_shannon_entropy": domain_entropy,
            "ip_reputation_score": ip_rep,
            "oauth_scope_count": oauth_scopes,
            "failed_login_count": failed_logins,
            "process_tree_anomaly_score": process_anomaly,
            "threat_label": cls,
            "priority": priority
        }
        data.append(record)

    df = pd.DataFrame(data)
    df.to_csv(output_path, index=False)
    print(f"Successfully generated {len(df)} telemetry records at {output_path}")
    return df

if __name__ == "__main__":
    out_dir = os.path.dirname(os.path.abspath(__file__))
    generate_dataset(num_samples=2500, output_path=os.path.join(out_dir, "soc_master_telemetry.csv"))
