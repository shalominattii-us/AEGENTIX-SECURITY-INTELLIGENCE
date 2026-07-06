#!/usr/bin/env python3
"""
SOVEREIGN OSINT Armada Launcher
Handles Docker profiles, output aggregation, and report generation.
"""
import argparse
import subprocess
import json
import sys
from pathlib import Path
from datetime import datetime

PROFILES = {
    "recon": ["subfinder", "amass", "theharvester"],
    "scan": ["nuclei"],
    "exploit": ["metasploit", "sqlmap"],
    "full": ["subfinder", "amass", "theharvester", "nuclei"]
}

OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

def run_profile(profile: str, target: str):
    if profile not in PROFILES:
        print(f"[!] Unknown profile: {profile}")
        sys.exit(1)

    print(f"[+] Launching OSINT profile: {profile} against {target}")
    compose_file = Path("docker/core.yml")

    cmd = [
        "docker", "compose", "-f", str(compose_file),
        "--profile", profile, "up", "--remove-orphans"
    ]

    env = {"TARGET": target}
    subprocess.run(cmd, env={**env, **dict(subprocess.os.environ)})

    aggregate(target, profile)

def aggregate(target: str, profile: str):
    report = {
        "target": target,
        "profile": profile,
        "timestamp": datetime.utcnow().isoformat(),
        "findings": []
    }

    for f in OUTPUT_DIR.glob("*"):
        if f.is_file():
            report["findings"].append({"file": f.name, "size": f.stat().st_size})

    report_file = OUTPUT_DIR / f"report_{target}_{datetime.now():%Y%m%d_%H%M%S}.json"
    report_file.write_text(json.dumps(report, indent=2))
    print(f"[+] Report saved: {report_file}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOVEREIGN OSINT Launcher")
    parser.add_argument("--profile", "-p", default="recon", help="recon|scan|exploit|full")
    parser.add_argument("--target", "-t", required=True, help="Target domain/IP")
    args = parser.parse_args()
    run_profile(args.profile, args.target)
