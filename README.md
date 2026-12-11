# CyberSentinel

**Monitor. Detect. Protect.**

CyberSentinel is a lightweight, self-hosted Security Operations Center (SOC) dashboard for website and Linux infrastructure monitoring. The project was deployed on an Oracle Cloud Ubuntu instance using Apache HTTPS reverse proxying and systemd.

## Features

- Website availability checks, response times and retained history.
- TLS certificate expiry and trust checks; six-control HTTP security-header assessment.
- Linux CPU, memory, disk and uptime snapshots; bounded SSH and Apache log summaries.
- Threshold-based in-app alerts with deduplication and recovery.
- Incident creation, linking and status management.
- Reports with 30 UTC calendar days of recorded availability, plus CSV and JSON exports.
- Session-based authentication, user-specific data access and owner-only host telemetry.

## Architecture

```mermaid
flowchart TD
    A[Browser] -->|HTTPS| B[Apache reverse proxy]
    B -->|Loopback port 3000| C[Node.js / Express]
    C --> D[(SQLite)]
    C --> E[Monitoring worker]
    E --> F[Approved public website endpoints]
    G[Linux systemd collector] --> H[Sanitized local JSON snapshot]
    H --> C
```

## Technology stack

Node.js 22, Express, SQLite (node:sqlite), Helmet, dotenv, HTML, CSS, JavaScript, Python 3, Apache2, Ubuntu, systemd, Oracle Cloud Infrastructure and Let's Encrypt.

## Local setup

Requires a maintained Node.js 22 release with `node:sqlite` support and npm. Python 3 is needed only for the Linux collector.

```sh
npm ci
npm test
npm audit
```

Copy `.env.example` to `.env` (`copy .env.example .env` on Windows CMD; `cp .env.example .env` on Linux). Set `MONITOR_ALLOWED_HOSTS` to a comma-separated list of exact public hostnames you own or are authorized to monitor. Enable `MONITOR_ENABLED=true` for scheduled checks. Set `SERVER_MONITOR_OWNER_EMAIL` to an existing dashboard account only if host telemetry is configured. Start the app:

```sh
npm start
```

Open `http://localhost:3000`. Register a local account with a strong unique password. The database is initialized automatically; production data is not included.

## API overview

| Route group | Purpose |
|---|---|
| `/api/auth` | Register (when enabled), login, logout |
| `/api/websites` | Website management, checks, stats and history |
| `/api/ssl` | TLS certificate checks |
| `/api/security` | Security header checks |
| `/api/server-monitoring` | Owner-only host snapshots |
| `/api/operations` | Alerts and incidents |
| `/api/reports` | Reports and `/download.csv`, `/download.json` |
| `/api/health` | Authenticated application health |

Mutating requests must follow the application's origin and request-header checks. Review route source and tests for request formats.

## Production deployment overview

Use a dedicated non-root application account, loopback-only Node.js, an HTTPS reverse proxy and a systemd service. Set `NODE_ENV=production`, `APP_ORIGIN` to the exact HTTPS origin, and disable registration after provisioning the owner account. If enabling Express proxy trust, restrict it to loopback and sanitize forwarded headers in Apache. Configure the Linux collector from `deployment/agent/` and grant the app read-only access through `cybersentinel-read`; set `SERVER_SNAPSHOT_PATH=/var/lib/cybersentinel-agent/snapshot.json`. Never expose port 3000 publicly. Back up the database privately before updates. See the phase-specific notes in `deployment/` for module details (older phase notes describe historical setups).

## Security and verification

The application uses salted scrypt password hashes, hashed session tokens, HttpOnly cookies (Secure in production), same-origin request protections, user isolation, exact hostname allowlisting, public IPv4 validation and DNS pinning. Monitoring does not follow redirects. CSV exports neutralize formula prefixes. The Phase 13 Windows verification recorded 56 passing Node.js tests, no reported npm audit vulnerabilities, SQLite schema version 5, and no integrity or foreign-key errors. These results are not a comprehensive security audit.

## Limitations

- Recorded availability is not continuous uptime; missing days are not zero uptime.
- Header analysis is a limited baseline, not a full vulnerability scanner.
- Host snapshots are point-in-time measurements. Log summaries are bounded samples, not complete audit totals; invalid SSH users are not proof of compromise.
- Alerts are in-app; no email or SMS delivery is implemented.
- Monitor only authorized destinations. Keep private configuration, database, snapshots, reports, SSH keys and credentials out of version control.


---

## Project Screenshots

### 1. Security Overview
![Security Overview](screenshots/dashboard.png)

### 2. Website Monitoring
![Website Monitoring](screenshots/website-monitoring.png)

### 3. SSL Security
![SSL Security](screenshots/ssl-security.png)

### 4. Security Header Analysis
![Security Analysis](screenshots/security-analysis.png)

### 5. Oracle Cloud Server Monitoring
![Server Monitoring](screenshots/server-monitoring.png)

### 6. Security Log Analysis
![Security Logs](screenshots/security-logs.png)

### 7. Automated Security Alerts
![Alerts](screenshots/alerts.png)

### 8. Incident Management
![Incident Management](screenshots/incidents.png)

### 9. Reports and Analytics
![Reports](screenshots/reports.png)
