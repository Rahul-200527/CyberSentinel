# CyberSentinel — Phase 9–10 setup

This update is based on the original project ZIP with the Phase 8 update applied. No npm packages or SQLite migration are required. The schema remains version 4. Back up your source files before extracting. The ZIP does not include .env, databases, node_modules or credentials.

## Local development (Windows)

1. Stop the local Node application. Back up the source and database, then extract the update into the project folder.
2. Add SERVER_MONITOR_OWNER_EMAIL to your local .env with the **existing dashboard login email** (not necessarily your cloud account email). Do not add an unregistered email; the owner check is disabled by default. Do not commit .env. Set SERVER_SNAPSHOT_PATH only if using a custom location.
3. Run npm test (expected 44 tests) and npm audit.
4. Upload deployment/agent to Ubuntu and install as described below. Pull a snapshot to Windows using deployment/pull-snapshot.ps1, then run npm run dev.

## Oracle collector (Ubuntu)

Upload the agent scripts to the existing SSH account. Run `sudo sh ~/cybersentinel-agent-upload/install.sh`. The installer copies files to root-owned locations, creates a read-only group for sanitized telemetry, adds the existing ubuntu user to the group, runs the collector, and enables a systemd timer. Reconnect SSH so group membership takes effect. No listening port is added. Inspect `systemctl status cybersentinel-agent.timer --no-pager` and `cat /var/lib/cybersentinel-agent/snapshot.json` after reconnecting.

The collector uses Python 3 standard library and Linux procfs, journalctl and Apache's default combined access logs. Root is used to read protected logs; systemd applies read-only filesystem and no-network protections. It writes only a small sanitized JSON snapshot atomically. The snapshot directory is not publicly served. Do not add the Node process to adm or give it sudo.

## Sync and later deployment

From CMD, run:

```
powershell -NoProfile -ExecutionPolicy RemoteSigned -File deployment\pull-snapshot.ps1 -KeyPath "C:\path\to\ssh-key.key" -Server YOUR_SERVER_IP -Watch
```

Use an existing trusted SSH host key and working non-interactive key authentication. Remove -Watch for a one-time import. Each recurring SSH pull may itself appear as a successful SSH authentication. The Windows sync stops if the laptop sleeps or the terminal closes; the Ubuntu collector continues. After cloud deployment, set SERVER_SNAPSHOT_PATH=/var/lib/cybersentinel-agent/snapshot.json and grant the dedicated app service account supplementary group cybersentinel-read. Disable public registration for production and pre-create the owner account. Do not copy SSH private keys to the cloud app. No SSH pulls are required once the app and collector run on the same server.

## Scope and limitations

CPU utilization is a short 250 ms sample; memory uses total minus available, disk measures the root filesystem, uptime is Linux boot uptime. The dashboard shows a stale warning after 3 minutes. Log counts cover only the most recent 1000 SSH journal entries and up to 256 KiB of each of access.log and ssl_access.log, filtered to 24 hours. Logs may rotate and some events may not be visible. No raw log text, usernames, IPs, or request paths are exported. SSH authentication and invalid-user events may overlap. HTTP 4xx/5xx are errors, not confirmed attacks. No historical event database or alert generation is included; those will be added in later phases. An unavailable source shows unknown instead of a misleading zero.

## Rollback

Stop local Node and restore the previous source files; no schema rollback is necessary. To stop the cloud collector: `sudo systemctl disable --now cybersentinel-agent.timer` and `sudo systemctl stop cybersentinel-agent.service`. This leaves Apache, SSH and Certbot unchanged. Remove the owner email setting to disable the telemetry API. Keep backups private.
