# netrawatch-patrol-runner

Standalone passive patrol runner for NetraWatch.

This repository executes scheduled **public, passive infrastructure lookups only**:
- Certificate Transparency logs (`crt.sh`)
- DNS resolution (`A` / `AAAA` / `NS` / `MX`)
- WHOIS registrar and domain creation dates (for resolving domains only)
- Public IP ownership via RDAP (`https://rdap.org/ip/<ip>`) with 7-day caching

It never loads web pages, takes screenshots, logs into sites, or submits forms.

## Data & Privacy
- Results are written directly to a private PostgreSQL database supplied via the `NETRAWATCH_DATABASE_URL` repository secret.
- No complaint records, officer accounts, or case data are stored in this repository.
- Automated findings are stored as `"Unverified lead"` for human officer review, not proof of fraud.

## Schedule
Runs every 30 minutes via GitHub Actions (`.github/workflows/patrol.yml`) and supports manual runs via `workflow_dispatch`. Concurrency is guarded so runs never overlap.

## Credits
If local DB-IP Lite databases are used: IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0).
