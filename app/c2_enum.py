#!/usr/bin/env python3
"""Active C2 enumeration: scan + banner + redis/stratum probe."""
import socket, json, time, hashlib, ipaddress
from pathlib import Path
import threading
import requests
import subprocess
import re

OUT_DIR = Path('/opt/webpot/c2_enum')
OUT_DIR.mkdir(exist_ok=True)
SEEN_FILE = OUT_DIR / 'seen_ips.json'

# Telegram
import os as _os
import sys as _es; _es.path.insert(0, "/opt/webpot/app")
import env_loader as _envl  # noqa: F401
BOT = _os.environ.get("TELEGRAM_BOT_PG","")
CHAT = _os.environ.get("TELEGRAM_CHAT","CHAT_ID_PLACEHOLDER")
# Lock para thread safety
_lock = threading.Lock()

def _load_seen():
    try:
        return json.loads(SEEN_FILE.read_text()) if SEEN_FILE.exists() else {}
    except: return {}

def _save_seen(d):
    try: SEEN_FILE.write_text(json.dumps(d))
    except: pass

def _is_safe(ip):
    """No escanear IPs privadas/local."""
    try:
        a = ipaddress.ip_address(ip)
        if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved:
            return False
        return True
    except: return False

def _alert(msg):
    try:
        requests.post(f"https://api.telegram.org/bot{BOT}/sendMessage",
            json={'chat_id': CHAT, 'text': msg[:4000], 'parse_mode': 'HTML', 'disable_web_page_preview': True},
            timeout=5)
    except: pass

def _port_check(ip, port, timeout=2):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, port))
        s.close()
        return True
    except: return False

def _banner(ip, port, send=b'', timeout=3):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, port))
        if send: s.send(send)
        data = s.recv(1024)
        s.close()
        return data.decode('utf-8','replace')[:200]
    except: return ''

def _http_check(ip, port, scheme='http'):
    try:
        r = requests.get(f"{scheme}://{ip}:{port}/", timeout=5, verify=False, allow_redirects=False)
        return {
            'status': r.status_code,
            'server': r.headers.get('Server',''),
            'title': re.search(r'<title>([^<]+)</title>', r.text[:5000], re.I).group(1) if '<title>' in r.text[:5000].lower() else '',
            'size': len(r.content),
        }
    except: return None

def _redis_probe(ip, port=6379):
    try:
        s = socket.socket()
        s.settimeout(3)
        s.connect((ip, port))
        s.send(b"*1\r\n$4\r\nINFO\r\n")
        data = s.recv(4096).decode('utf-8','replace')
        s.close()
        if 'redis_version' in data:
            v = re.search(r'redis_version:(\S+)', data)
            return {'open': True, 'version': v.group(1) if v else '?', 'no_auth': True}
        if 'NOAUTH' in data:
            return {'open': True, 'no_auth': False}
        return {'open': True}
    except: return None

def _stratum_probe(ip, port):
    try:
        s = socket.socket()
        s.settimeout(3)
        s.connect((ip, port))
        s.send(b'{"id":1,"method":"login","params":{"login":"x","pass":"x"}}\n')
        data = s.recv(2048).decode('utf-8','replace')
        s.close()
        if 'job' in data.lower() or 'jsonrpc' in data.lower():
            r = {'open': True}
            algo = re.search(r'"algo":"([^"]+)"', data)
            if algo: r['algo'] = algo.group(1)
            height = re.search(r'"height":(\d+)', data)
            if height: r['height'] = height.group(1)
            return r
        return None
    except: return None

def _nmap_top(ip):
    """nmap fast top-50 puertos."""
    try:
        r = subprocess.run(['nmap','-Pn','-T4','--top-ports','50','--max-retries','1','-oG','-',ip],
            capture_output=True, text=True, timeout=60)
        ports = re.findall(r'(\d+)/open/', r.stdout)
        return list(set(ports))
    except: return []

def _whois(ip):
    try:
        r = subprocess.run(['whois', ip], capture_output=True, text=True, timeout=10)
        out = r.stdout
        m = re.search(r'(?i)(?:OrgName|netname|owner):\s*(.+)', out)
        c = re.search(r'(?i)country:\s*(\w+)', out)
        a = re.search(r'(?i)abuse[^:]*:\s*(\S+@\S+)', out)
        return {'org': m.group(1).strip() if m else '', 'country': c.group(1) if c else '', 'abuse': a.group(1) if a else ''}
    except: return {}

def enumerate_target(ip, hint_port=None, source='unknown'):
    """Enumera C2/atacante. Background thread safe."""
    if not _is_safe(ip):
        return
    with _lock:
        seen = _load_seen()
        last = seen.get(ip, 0)
        if time.time() - last < 86400:  # 24h dedupe
            return
        seen[ip] = time.time()
        _save_seen(seen)

    result = {'ip': ip, 'ts': int(time.time()), 'source': source, 'open_ports': [], 'services': {}}

    # 1. nmap top puertos
    ports = _nmap_top(ip)
    if hint_port and hint_port not in ports:
        ports.append(str(hint_port))
    result['open_ports'] = sorted(set(int(p) for p in ports if p.isdigit()))

    # 2. WHOIS
    result['whois'] = _whois(ip)

    # 3. Banner grab por puerto
    for port in result['open_ports']:
        port = int(port)
        if port in (22, 2200, 2222):
            b = _banner(ip, port)
            if b: result['services'][f'ssh:{port}'] = b.strip()
        elif port in (80, 8080, 8000, 8081, 8181, 8888):
            h = _http_check(ip, port, 'http')
            if h: result['services'][f'http:{port}'] = h
        elif port in (443, 8443):
            h = _http_check(ip, port, 'https')
            if h: result['services'][f'https:{port}'] = h
        elif port == 6379:
            r = _redis_probe(ip, port)
            if r: result['services'][f'redis:{port}'] = r
        elif port in (3333, 4444, 5555, 7777, 9000, 14444):
            r = _stratum_probe(ip, port)
            if r: result['services'][f'stratum:{port}'] = r
            else:
                b = _banner(ip, port)
                if b: result['services'][f'unknown:{port}'] = b.strip()
        else:
            b = _banner(ip, port)
            if b: result['services'][f'unknown:{port}'] = b.strip()

    # Save full result
    out = OUT_DIR / f"{ip}_{result['ts']}.json"
    try: out.write_text(json.dumps(result, indent=2))
    except: pass

    # Alert summary
    interesting = []
    if result['services'].get(f'redis:6379', {}).get('no_auth'):
        interesting.append('🔓 Redis sin auth (probable pwned)')
    for svc, info in result['services'].items():
        if 'stratum' in svc:
            algo = info.get('algo','?') if isinstance(info,dict) else '?'
            interesting.append(f"⛏️ Stratum {svc.split(chr(58))[1]} algo={algo}")
        if 'http' in svc and isinstance(info, dict) and info.get('title'):
            interesting.append(f"🌐 {svc} title='{info['title']}'")
        if 'ssh' in svc:
            interesting.append(f"🔑 SSH: {info[:60]}")

    msg = f"🛰️ <b>C2 ENUM</b>\n\n<b>IP</b>: <code>{ip}</code>\n<b>Source</b>: {source}\n<b>Country</b>: {result['whois'].get('country','?')}\n<b>Org</b>: {result['whois'].get('org','?')[:60]}\n<b>Abuse</b>: <code>{result['whois'].get('abuse','?')}</code>\n<b>Open ports</b>: {result['open_ports']}\n\n"
    if interesting:
        msg += "<b>Highlights</b>:\n" + '\n'.join(interesting[:10])
    _alert(msg)

def enqueue(ip, port=None, source='unknown'):
    """Lanza enum en background, no bloquea pot."""
    threading.Thread(target=enumerate_target, args=(ip, port, source), daemon=True).start()

if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1:
        enumerate_target(sys.argv[1], source='manual')
        print("Done")
