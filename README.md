# AEGIS SKYSHIELD™
**Advanced Server Defense System**  
**MADE BY SKYKING™**

Public defensive monitoring project for Ubuntu/Debian. Includes safe installation, host health snapshots, Master/Slave role configuration groundwork, audit events, and Ghost Files™ integrity monitoring.

## Install
Review first, then:
```bash
git clone https://github.com/Karmanjot112/AEGIS-SKYSHIELD.git
cd AEGIS-SKYSHIELD
sudo bash install.sh
```

The initial installer does not modify firewall rules or expose a public dashboard. Configure `/var/lib/aegis-skyshield/.env` after installation.

## Ghost Files™
Monitors explicitly configured decoy paths, records hashes, and detects changes. It does not corrupt files or damage the VPS. Store baselines separately with restrictive permissions.

## Important limitation
Origin VPS software cannot absorb a volumetric attack that saturates the provider's upstream link. Use provider-level DDoS filtering, scrubbing, or a properly routed protected gateway. A remote Slave does not filter another host unless traffic is routed through it or upstream filtering is provided.

Early development scaffold; not a complete DDoS mitigation product. Never commit credentials, tokens, license keys, or private keys.

© 2026 SKYKING™ · ALL RIGHTS RESERVED
