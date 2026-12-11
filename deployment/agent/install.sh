#!/bin/sh
set -eu
# Run with sudo from an uploaded copy of this directory.
cd "$(dirname "$0")"
getent group cybersentinel-read >/dev/null || groupadd --system cybersentinel-read
install -d -o root -g root -m 0755 /opt/cybersentinel-agent
install -d -o root -g cybersentinel-read -m 0750 /var/lib/cybersentinel-agent
install -o root -g root -m 0644 collect.py /opt/cybersentinel-agent/collect.py
install -o root -g root -m 0644 cybersentinel-agent.service /etc/systemd/system/cybersentinel-agent.service
install -o root -g root -m 0644 cybersentinel-agent.timer /etc/systemd/system/cybersentinel-agent.timer
# Give the existing SSH operator read-only access to sanitized snapshots.
usermod -aG cybersentinel-read ubuntu
systemctl daemon-reload
systemctl start cybersentinel-agent.service
systemctl enable --now cybersentinel-agent.timer
systemctl status cybersentinel-agent.timer --no-pager
