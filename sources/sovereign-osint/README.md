# sovereign-osint

Docker-based OSINT Armada + Windows-native recon scripts for SOVEREIGN.

## Quick Start (Docker)

```bash
cd docker
docker compose --profile recon up
```

## Quick Start (Windows Native)

```powershell
.\scripts\quick-recon.ps1 -Target example.com
```

## Profiles

- `recon` — subfinder, amass, theHarvester
- `scan` — nuclei vulnerability scanning
- `exploit` — metasploit, sqlmap
- `full` — everything
