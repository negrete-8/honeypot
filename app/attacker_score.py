#!/usr/bin/env python3
"""Cross-pot attacker scoring.

Each pot calls record_hit(ip, pot, event) when it sees activity.
We maintain SQLite at /opt/webpot/db/attacker_score.db with:
  - hits(id, ip, pot, event, ts)
  - scores(ip, score, first_seen, last_seen, pots_set, alerted)

APT score formula:
  +1 per hit (capped 50)
  +10 per unique pot beyond first (multi-pot = serious)
  +20 for high-value events (SLAVEOF, COPY FROM PROGRAM, CREATE FUNCTION RCE,
       Docker chroot exec, AntSword interaction, SSH SFTP upload)

Alert threshold: score >= 50 triggers a one-time APT alert.
"""
import sqlite3, threading, time, json, os
from pathlib import Path

DB_PATH = Path('/opt/webpot/db/attacker_score.db')
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

_lock = threading.Lock()

HIGH_VALUE_EVENTS = {
    'redis-slaveof','redis-eval','redis-config-set',
    'pg-copy-program','pg-create-function','pg-url',
    'docker-exec','docker-chroot','docker-images-create',
    'antsword-cmd','webshell-upload',
    'ssh-sftp-upload','ssh-cmd-malicious'
}

def _conn():
    c = sqlite3.connect(str(DB_PATH), timeout=5, isolation_level=None)
    c.execute('PRAGMA journal_mode=WAL')
    return c

def _init():
    with _lock, _conn() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            pot TEXT NOT NULL,
            event TEXT,
            ts INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_hits_ip ON hits(ip);
        CREATE TABLE IF NOT EXISTS scores (
            ip TEXT PRIMARY KEY,
            score INTEGER DEFAULT 0,
            first_seen INTEGER,
            last_seen INTEGER,
            pots TEXT DEFAULT '',
            alerted INTEGER DEFAULT 0
        );
        ''')

_init()

def record_hit(ip, pot, event=''):
    """Called by pots. Returns (score, pots_count, alert_now bool)."""
    if not ip or ip in ('127.0.0.1','::1','?'): return (0,0,False)
    ts = int(time.time())
    pot = (pot or 'unknown').lower()
    event = (event or '').lower()
    high = event in HIGH_VALUE_EVENTS
    try:
        with _lock, _conn() as c:
            c.execute('INSERT INTO hits(ip,pot,event,ts) VALUES (?,?,?,?)', (ip,pot,event,ts))
            row = c.execute('SELECT score,first_seen,pots,alerted FROM scores WHERE ip=?', (ip,)).fetchone()
            if row is None:
                pots_set = pot
                new_score = 1 + (20 if high else 0)
                c.execute('INSERT INTO scores(ip,score,first_seen,last_seen,pots,alerted) VALUES (?,?,?,?,?,0)',
                          (ip,new_score,ts,ts,pots_set))
                return (new_score, 1, False)
            score, first, pots_str, alerted = row
            pots_list = [p for p in pots_str.split(',') if p]
            new_pot = pot not in pots_list
            if new_pot:
                pots_list.append(pot)
            pots_count = len(pots_list)
            inc = 1 + (10 if new_pot and pots_count > 1 else 0) + (20 if high else 0)
            new_score = min(score + inc, 1000)
            alert_now = (alerted == 0) and (new_score >= 50)
            c.execute('UPDATE scores SET score=?, last_seen=?, pots=?, alerted=? WHERE ip=?',
                      (new_score, ts, ','.join(pots_list), 1 if alert_now else alerted, ip))
            return (new_score, pots_count, alert_now)
    except Exception:
        return (0,0,False)

def top_attackers(limit=20):
    try:
        with _lock, _conn() as c:
            rows = c.execute('SELECT ip,score,pots,first_seen,last_seen FROM scores ORDER BY score DESC LIMIT ?', (limit,)).fetchall()
            return [{'ip':r[0],'score':r[1],'pots':r[2].split(','),'first_seen':r[3],'last_seen':r[4]} for r in rows]
    except Exception:
        return []

def attacker_info(ip):
    try:
        with _lock, _conn() as c:
            r = c.execute('SELECT score,pots,first_seen,last_seen,alerted FROM scores WHERE ip=?', (ip,)).fetchone()
            if not r: return None
            hits = c.execute('SELECT pot,event,ts FROM hits WHERE ip=? ORDER BY ts DESC LIMIT 50', (ip,)).fetchall()
            return {'ip':ip,'score':r[0],'pots':r[1].split(','),'first_seen':r[2],'last_seen':r[3],'alerted':r[4],'recent_hits':[{'pot':h[0],'event':h[1],'ts':h[2]} for h in hits]}
    except Exception:
        return None

if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == 'top':
        for x in top_attackers(): print(x)
    elif len(sys.argv) > 2 and sys.argv[1] == 'info':
        print(json.dumps(attacker_info(sys.argv[2]), indent=2))
    else:
        print('usage: attacker_score.py top|info <ip>')
