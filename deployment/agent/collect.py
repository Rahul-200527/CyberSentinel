#!/usr/bin/env python3
"""Collect a bounded, sanitized snapshot of this Linux host. No network listener."""
import datetime as dt
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

OUT = Path('/var/lib/cybersentinel-agent/snapshot.json')
UTC = dt.timezone.utc
MAX_EVENTS = 50
MAX_BYTES = 256 * 1024
APACHE_LOGS = ('/var/log/apache2/access.log', '/var/log/apache2/ssl_access.log')

def stamp(t):
    return dt.datetime.fromtimestamp(t, UTC).isoformat(timespec='seconds').replace('+00:00', 'Z')

def cpu_ticks():
    with open('/proc/stat') as f:
        values = list(map(int, f.readline().split()[1:9]))
    return sum(values), values[3] + values[4]

def resources():
    total1, idle1 = cpu_ticks()
    time.sleep(0.25)
    total2, idle2 = cpu_ticks()
    delta = total2 - total1
    cpu = round(max(0, min(100, 100 * (1 - (idle2-idle1)/delta))), 1) if delta > 0 else None
    with open('/proc/meminfo') as f:
        mem = {line.split(':')[0]: int(line.split()[1])*1024 for line in f if line.split()[0] in ('MemTotal:', 'MemAvailable:')}
    disk = os.statvfs('/')
    with open('/proc/uptime') as f:
        uptime = int(float(f.read().split()[0]))
    return {'cpu_percent': cpu, 'memory_total_bytes': mem['MemTotal'], 'memory_used_bytes': mem['MemTotal']-mem['MemAvailable'], 'disk_total_bytes': disk.f_blocks*disk.f_frsize, 'disk_used_bytes': (disk.f_blocks-disk.f_bfree)*disk.f_frsize, 'uptime_seconds': uptime}

def ssh_event(message):
    if message.startswith(('Failed password ', 'Failed publickey ', 'Invalid user ')):
        return 'ssh_failed' if not message.startswith('Invalid user ') else 'ssh_invalid_user'
    if message.startswith(('Accepted password ', 'Accepted publickey ', 'Accepted keyboard-interactive/')):
        return 'ssh_accepted'
    return None

APACHE = re.compile(r'^\S+ \S+ \S+ \[([^\]]{1,48})\]\s+"[^"\r\n]*"\s+(\d{3})(?:\s|$)')

def apache_event(line):
    match = APACHE.search(line)
    if not match:
        return None
    status = int(match[2])
    if not 400 <= status <= 599:
        return None
    try:
        when = dt.datetime.strptime(match[1], '%d/%b/%Y:%H:%M:%S %z').timestamp()
    except ValueError:
        return None
    return {'time': stamp(when), 'type': 'http_5xx' if status >= 500 else 'http_4xx', 'http_status': status}

def recent_ssh():
    events = []
    try:
        result = subprocess.run(['/usr/bin/journalctl', '--unit=ssh.service', '--unit=sshd.service', '--since=24 hours ago', '--lines=1000', '--output=json', '--no-pager', '--quiet'], capture_output=True, text=True, errors='replace', timeout=8, check=True)
        for line in result.stdout.splitlines():
            try:
                item = json.loads(line)
                message = item.get('MESSAGE', '')
                if not isinstance(message, str):
                    continue
                kind = ssh_event(message)
                if kind:
                    events.append({'time': stamp(int(item['__REALTIME_TIMESTAMP'])/1000000), 'type': kind, 'http_status': None})
            except (ValueError, KeyError, TypeError, OverflowError, OSError):
                continue
        return events, 'sampled'
    except (OSError, subprocess.SubprocessError):
        return [], 'unavailable'

def recent_apache():
    events = []
    opened = False
    failed = False
    for name in APACHE_LOGS:
        try:
            with open(name, 'rb') as f:
                opened = True
                size = f.seek(0, os.SEEK_END)
                start = max(0, size-MAX_BYTES)
                f.seek(start)
                if start:
                    f.readline(MAX_BYTES)
                data = f.read(MAX_BYTES)
            for line in data.decode('utf-8', errors='replace').splitlines():
                event = apache_event(line)
                if event:
                    events.append(event)
        except FileNotFoundError:
            if name == APACHE_LOGS[0]:
                failed = True
        except OSError:
            failed = True
    return events, 'partial' if opened and failed else 'sampled' if opened else 'unavailable'

def collect():
    metrics = resources()
    ssh, ssh_status = recent_ssh()
    apache, apache_status = recent_apache()
    now = time.time()
    lower, upper = stamp(now-86400), stamp(now+60)
    events = sorted((e for e in ssh+apache if lower <= e['time'] <= upper), key=lambda e:e['time'], reverse=True)
    counts = {k: 0 for k in ('ssh_failed','ssh_invalid_user','ssh_accepted','http_4xx','http_5xx')}
    for e in events:
        counts[e['type']] += 1
    return {'version':1, 'collected_at':stamp(now), 'metrics':metrics, 'sources':{'ssh':ssh_status,'apache':apache_status}, 'counts':counts, 'events':events[:MAX_EVENTS]}

def main():
    snapshot = collect()
    # Same-directory rename ensures the reader sees only complete snapshots.
    fd, name = tempfile.mkstemp(prefix='.snapshot-', dir=OUT.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            os.fchmod(f.fileno(), 0o640)
            json.dump(snapshot, f, separators=(',', ':'))
            f.write('\n')
        os.replace(name, OUT)
    finally:
        if os.path.exists(name):
            os.unlink(name)

if __name__ == '__main__':
    main()
