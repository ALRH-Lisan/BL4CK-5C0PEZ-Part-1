# BL4CK-5C0PEZ: Subdomain Harvest (Part I)

**BL4CK-5C0PEZ** is a stealth‑grade reconnaissance framework built for operators who want clean, fast, and reliable passive discovery. This repo is **Part I (Phase 0 + 1)** — a fully working subdomain collection module with pro‑level output and structured results.

## Why It Hits Different
- **Signal-first output**: every source announces start/finish, timing, and counts.
- **Organized runs**: each target gets its own folder with logs and exports.
- **Clean data**: strict hostname filtering removes email noise and garbage.

## What You Get (Part I)
- Passive subdomain enumeration via **21 sources**
- SQLite storage + `subdomains.txt` export
- Text‑only UX with live progress and a high‑signal banner

## Quick Start
```bash
python ultimate.py -d example.com
```

## Output Layout
```
output/
  example.com/
    run_YYYYMMDD_HHMMSS/
      recon.db
      ultimate.log
      subdomains.txt
```

## Passive Sources (21)
Free/no‑key:
- crtsh, alienvault, urlscan, certspotter, bufferover, hackertarget,
  threatcrowd, threatminer, anubis, sonar, wayback

API key:
- chaos, securitytrails, shodan, virustotal, leakix, fullhunt,
  rapiddns, whoisxmlapi, binaryedge, censys

## Roadmap
- **Part II (Phase 2)**: wildcard detection, brute‑force, permutations, DNS validation
- **Part III+**: enrichment, probing, scanning, reporting
- Final merge → **BL4CK-5C0PEZ M4X (v7.0)**

## Install
```bash
pip install -r requirements.txt
```

---
If you want fast passive recon with professional output and no UI noise, **BL4CK-5C0PEZ** is built for you.
