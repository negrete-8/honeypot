#!/usr/bin/env python3
import socket, threading, time, json, requests, re
import sys as _cep_sys
_cep_sys.path.insert(0, "/opt/webpot/app")
try:
    from c2_enum import enqueue as _c2_enqueue
except Exception:
    def _c2_enqueue(*a, **k): pass
from pathlib import Path
import sys as _ascore_sys
_ascore_sys.path.insert(0, "/opt/webpot/app")
try:
    from attacker_score import record_hit as _ascore_record
except Exception:
    def _ascore_record(ip, pot, event=''): return (0,0,False)


import os as _os
import sys as _es; _es.path.insert(0, "/opt/webpot/app")
import env_loader as _envl  # noqa: F401
import tracker as _tracker
import callback_handler as _cb
BOT = _os.environ.get("TELEGRAM_BOT_REDIS","")
CHAT = _os.environ.get("TELEGRAM_CHAT","CHAT_ID_PLACEHOLDER")
LOG = Path("/opt/webpot/logs/redis.log")
LOG.parent.mkdir(parents=True, exist_ok=True)


def geoip(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=country,countryCode,city,regionName,isp,org,as", timeout=2)
        if r.status_code == 200:
            d = r.json()
            return {'country':d.get('country','?'),'cc':d.get('countryCode','??'),'city':d.get('city','?'),
                    'region':d.get('regionName','?'),'isp':d.get('isp', d.get('org','?')),'asn':d.get('as','?')}
    except: pass
    return {'country':'?','cc':'??','city':'?','region':'?','isp':'?','asn':'?'}

VPN_KEYS = ['vpn','proxy','tor','mullvad','nordvpn','expressvpn','privateinternet','protonvpn','surfshark','cyberghost','m247','perfect privacy']
HOST_KEYS = ['hosting','datacenter','cloud','amazon','google','microsoft','digitalocean','linode','vultr','hetzner','ovh','contabo','ipxo','choopa','quadranet','m247']

FLAGS = {'ES':'🇪🇸','US':'🇺🇸','CN':'🇨🇳','RU':'🇷🇺','DE':'🇩🇪','FR':'🇫🇷','GB':'🇬🇧','NL':'🇳🇱','RO':'🇷🇴','BG':'🇧🇬','VN':'🇻🇳','IN':'🇮🇳','BR':'🇧🇷','TR':'🇹🇷','UA':'🇺🇦','PL':'🇵🇱','IT':'🇮🇹','HK':'🇭🇰','SG':'🇸🇬','CA':'🇨🇦','MX':'🇲🇽','KR':'🇰🇷','JP':'🇯🇵','ID':'🇮🇩','TW':'🇹🇼','AU':'🇦🇺'}

def enriched_alert(prefix, ip, extra, sock=None):
    """Tracker-enriched alert: RDAP whois, Tor detection, TCP fp where possible."""
    try:
        meta = _tracker.enrich(ip, sock=sock)
        block = _tracker.format_telegram(meta) or ''
        if block:
            return f"{prefix}\n\n{block}\n\n{extra}"
    except Exception:
        pass
    # fallback to old behavior if tracker fails
    geo = geoip(ip)
    flag = FLAGS.get(geo['cc'],'🏴')
    isp_lower = (geo.get('isp','') or '').lower()
    org_check = isp_lower + ' ' + (geo.get('asn','') or '').lower()
    if any(x in org_check for x in VPN_KEYS):
        tag = "⚠️ <b>VPN/Proxy</b>"
    elif any(x in org_check for x in HOST_KEYS):
        tag = "☁️ <b>Hosting/Cloud</b>"
    else:
        tag = "🏠 <b>RESIDENTIAL — IP real probable</b>"
    msg = f"{prefix}\n\n<b>🌍 Origen</b>\n{flag} <code>{ip}</code>\n📌 {geo['city']}, {geo['country']}\n🏢 {geo['isp'][:60]}\n🔢 {geo['asn']}\n{tag}\n\n{extra}"
    return msg

def alert(msg):
    try: requests.post(f"https://api.telegram.org/bot{BOT}/sendMessage",
        json={'chat_id':CHAT,'text':msg[:4000],'parse_mode':'HTML','disable_web_page_preview':True}, timeout=3)
    except: pass

def log_event(ip, port, cmd, args):
    with open(LOG,'a') as f: f.write(json.dumps({'ts':int(time.time()),'ip':ip,'port':port,'cmd':cmd,'args':args[:10]})+'\n')

def parse_resp(data):
    try:
        lines = data.split(b'\r\n')
        if not lines or not lines[0].startswith(b'*'): return None
        n = int(lines[0][1:])
        args = []
        i = 1
        for _ in range(n):
            if i >= len(lines): break
            if lines[i].startswith(b'$'):
                i += 1
                if i < len(lines): args.append(lines[i].decode('utf-8','replace'))
            i += 1
        return args
    except: return None

INFO_RESPONSE = b"""# Server
redis_version:6.0.16
redis_mode:standalone
os:Linux 5.15.0-91-generic x86_64
process_id:967
tcp_port:6379
uptime_in_seconds:1234567

# Clients
connected_clients:3

# Memory
used_memory_human:8.15M

# Stats
total_connections_received:42173
total_commands_processed:891234

# Replication
role:master

# Keyspace
db0:keys=147,expires=0,avg_ttl=0
"""


def _fake_redis_keys(pattern='*'):
    import fnmatch
    ks = [
        'user:1001','user:1002','user:1003','user:1042',
        'session:c3f8a9d2b1','session:7e4d2a1f9c','session:a83b5c92ef',
        'cache:home','cache:products','cache:popular',
        'rate_limit:10.0.0.5','rate_limit:172.16.0.12',
        'config:app','config:smtp','config:db',
        'stats:daily:2026-05-20','stats:hourly',
        'queue:tasks','queue:emails','queue:logs',
        'lock:cron:hourly','lock:backup',
        'token:api:abc123','token:api:xyz789',
    ]
    if pattern in ('*',''): return ks
    return [k for k in ks if fnmatch.fnmatchcase(k, pattern)]

def _fake_redis_value(key):
    if not key: return None
    if key.startswith('user:'):
        uid=key.split(':',1)[1] if ':' in key else '0'
        return '{"id":'+uid+',"name":"user'+uid+'","email":"u'+uid+'@example.com","role":"user"}'
    if key.startswith('session:'):
        return 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMSIsImV4cCI6MTczMjQwMDAwMH0.fake_signature'
    if key.startswith('cache:'):
        return '<html><body>cached</body></html>'
    if key.startswith('config:'):
        return 'host=localhost\nport=5432\nname=app'
    if key.startswith('stats:'):
        return '42'
    if key.startswith('queue:'):
        return '[]'
    if key.startswith('lock:'):
        return '1'
    if key.startswith('token:'):
        return 'sk_live_'+key.split(':')[-1]
    return None


def _redis_info_banner():
    import random
    versions = ['7.2.4','7.2.3','7.0.15','7.0.11','6.2.14','6.2.13']
    os_list = ['Linux 6.1.0-45-amd64 x86_64','Linux 5.15.0-91-generic x86_64','Linux 6.5.0-26-generic x86_64','Linux 5.10.0-28-amd64 x86_64']
    archs = ['64']
    v = random.choice(versions)
    osv = random.choice(os_list)
    arch = random.choice(archs)
    uptime = random.randint(86400*7, 86400*120)
    rss = random.randint(10*1024*1024, 80*1024*1024)
    clients = random.randint(1, 12)
    return ('# Server\r\nredis_version:'+v+'\r\nredis_git_sha1:00000000\r\nredis_git_dirty:0\r\nredis_build_id:abc123def456\r\nredis_mode:standalone\r\nos:'+osv+'\r\narch_bits:'+arch+'\r\nmultiplexing_api:epoll\r\nprocess_id:'+str(random.randint(800,9000))+'\r\nrun_id:'+''.join(random.choices('0123456789abcdef',k=40))+'\r\ntcp_port:6379\r\nuptime_in_seconds:'+str(uptime)+'\r\n'
            '# Clients\r\nconnected_clients:'+str(clients)+'\r\n'
            '# Memory\r\nused_memory:'+str(rss)+'\r\nused_memory_human:'+str(rss//1024//1024)+'.00M\r\nused_memory_rss:'+str(rss+1024*1024)+'\r\nmaxmemory:0\r\nmaxmemory_policy:noeviction\r\n'
            '# Persistence\r\nloading:0\r\nrdb_changes_since_last_save:'+str(random.randint(0,5000))+'\r\nrdb_bgsave_in_progress:0\r\nrdb_last_save_time:'+str(__import__('time').time().__int__()-3600)+'\r\nrdb_last_bgsave_status:ok\r\n'
            '# Stats\r\ntotal_connections_received:'+str(random.randint(1000,99999))+'\r\ntotal_commands_processed:'+str(random.randint(50000,999999))+'\r\n'
            '# Replication\r\nrole:master\r\nconnected_slaves:0\r\nmaster_replid:'+''.join(random.choices('0123456789abcdef',k=40))+'\r\n'
            '# Keyspace\r\ndb0:keys=24,expires=0,avg_ttl=0\r\n').encode()

def handle(conn, addr):
    ip, port = addr
    try:
        sess_config = {'dir': '/var/lib/redis', 'dbfilename': 'dump.rdb'}

        first = True
        while True:
            data = conn.recv(8192)
            if not data: break
            args = parse_resp(data)
            if not args:
                try: args = data.decode('utf-8','replace').strip().split()
                except: break
            if not args: continue
            cmd = args[0].upper()
            cmd_args = args[1:]
            log_event(ip, port, cmd, cmd_args)
            try:
                _r_event = 'redis-slaveof' if cmd in ('SLAVEOF','REPLICAOF') else ('redis-config-set' if (cmd == 'CONFIG' and cmd_args and cmd_args[0].upper() == 'SET') else ('redis-eval' if cmd in ('EVAL','SCRIPT') else 'redis-cmd'))
                _r_score, _r_pots, _r_alert = _ascore_record(addr[0], 'redis', _r_event)
                if _r_alert:
                    try:
                        alert(f"\U0001f6a8 <b>APT MULTI-POT ATTACKER</b>\n\nIP <code>{addr[0]}</code> score={_r_score} pots={_r_pots} (latest=redis/{_r_event})")
                    except: pass
            except Exception: pass
            # NO alertar probes triviales — solo se guarda en log
            if cmd in ('SLAVEOF','REPLICAOF') and len(cmd_args) >= 2 and cmd_args[0].upper() != 'NO':
                import threading as _thr
                try:
                    _c2_enqueue(cmd_args[0], port=int(cmd_args[1]) if str(cmd_args[1]).isdigit() else None, source="redis-slaveof-master")
                except Exception: pass
                _thr.Thread(target=fetch_redis_slave_payload, args=(cmd_args[0], cmd_args[1], addr[0]), daemon=True).start()
            if cmd == 'CONFIG' and len(cmd_args) >= 3 and cmd_args[0].upper() == 'SET':
                sess_config[cmd_args[1].lower()] = cmd_args[2]
            if cmd in ('CONFIG','SLAVEOF','MODULE','REPLICAOF','EVAL','SCRIPT','DEBUG'):
                try:
                    _hdr_r = (
                        "🚨 <b>REDIS EXPLOIT</b>\n\n"
                        "<b>IP</b>: <code>" + ip + "</code>\n"
                        "<b>⚡ " + cmd + "</b>\n"
                        "<code>" + " ".join(cmd_args[:10])[:500] + "</code>"
                    )
                    _cb.alert_smart(BOT, CHAT, _hdr_r, ip=ip, source_pot="redis")
                except Exception:
                    alert(enriched_alert("🚨 <b>REDIS EXPLOIT</b>", ip, f"<b>⚡ {cmd}</b>\n<code>{' '.join(cmd_args[:10])[:500]}</code>", sock=conn)[:4000])
            if cmd == 'AUTH': conn.send(b"+OK\r\n")
            elif cmd == 'PING':
                if cmd_args: conn.send(f"${len(cmd_args[0])}\r\n{cmd_args[0]}\r\n".encode())
                else: conn.send(b"+PONG\r\n")
            elif cmd == 'INFO':
                _info_b = _redis_info_banner()
                conn.send(b"$" + str(len(_info_b)).encode() + b"\r\n" + _info_b + b"\r\n")
            elif cmd == 'CONFIG' and cmd_args and cmd_args[0].upper() == 'GET':
                if len(cmd_args) > 1:
                    key = cmd_args[1].lower()
                    val = sess_config.get(key, '')
                    if val:
                        kb = key.encode()
                        vb = str(val).encode()
                        resp = b"*2\r\n$" + str(len(kb)).encode() + b"\r\n" + kb + b"\r\n$" + str(len(vb)).encode() + b"\r\n" + vb + b"\r\n"
                        conn.send(resp)
                    else:
                        conn.send(b"*0\r\n")
                else:
                    conn.send(b"*0\r\n")
            elif cmd == 'SET' and len(cmd_args) >= 2:
                key = cmd_args[0]
                value = cmd_args[1]
                # Detect malicious payloads in SET value
                is_mal = False; mal_type = ''
                value_str = value if isinstance(value, str) else value.decode('utf-8','replace')
                if len(value_str) > 1_048_576:  # 1MB max
                    value_str = value_str[:1_048_576]
                if '<?php' in value_str or '<?=' in value_str:
                    is_mal = True; mal_type = 'webshell-php'
                elif 'ssh-rsa' in value_str or 'ssh-ed25519' in value_str:
                    is_mal = True; mal_type = 'ssh-key-drop'
                elif re.search(r'(\*\s+){4,}', value_str):
                    is_mal = True; mal_type = 'cron-job'
                elif re.search(r'(wget|curl)\s+http', value_str, re.I):
                    is_mal = True; mal_type = 'command-injection'
                elif len(value_str) > 200:
                    is_mal = True; mal_type = 'suspicious-large-set'

                if is_mal:
                    import hashlib as _hl, threading as _thr2, re as _re2
                    val_str = value_str
                    h = _hl.sha256(val_str.encode()).hexdigest()
                    try:
                        from pathlib import Path as _P
                        outp = _P(f'/opt/webpot/captured_shells/{h}_redis_set_{mal_type}.txt')
                        outp.write_text(f'KEY: {key}\nTYPE: {mal_type}\nFROM: {addr[0]}\n\n--- VALUE ---\n{val_str}')
                    except: pass
                    alert(f"🚨 <b>REDIS PAYLOAD CAPTURED</b>\n\n<b>From IP</b>: <code>{addr[0]}</code>\n<b>Type</b>: {mal_type}\n<b>Key</b>: <code>{key[:50]}</code>\n<b>SHA256</b>: <code>{h}</code>\n<b>Size</b>: {len(val_str)} bytes\n\n<pre>{val_str[:500]}</pre>")

                    # Extract + fetch URLs in value
                    for u in _re2.findall(r'https?://[\w.\-/:?=&%]+', val_str):
                        _thr2.Thread(target=_redis_fetch_url, args=(u, addr[0]), daemon=True).start()
                    for u in _re2.findall(r'(?:wget|curl)(?:\s+-[A-Za-z]+)*\s+([\w.\-]+(?::\d+)?(?:/[\w.\-/]*)?)', val_str):
                        if not u.startswith('http'): u = 'http://' + u
                        _thr2.Thread(target=_redis_fetch_url, args=(u, addr[0]), daemon=True).start()
                conn.send(b"+OK\r\n")
            elif cmd == 'EVAL' and len(cmd_args) >= 1:
                script = str(cmd_args[0])
                import hashlib as _hl2, threading as _thr3, re as _re3
                from pathlib import Path as _P2
                h = _hl2.sha256(script.encode()).hexdigest()
                try:
                    _P2(f'/opt/webpot/captured_shells/{h}_redis_eval.lua').write_text(f'FROM: {addr[0]}\n\n{script}')
                except: pass
                alert(f"🚨 <b>REDIS EVAL SCRIPT</b>\n\n<b>From IP</b>: <code>{addr[0]}</code>\n<b>SHA256</b>: <code>{h}</code>\n<b>Size</b>: {len(script)} bytes\n\n<pre>{script[:600]}</pre>")
                for u in _re3.findall(r'https?://[\w.\-/:?=&%]+', script):
                    _thr3.Thread(target=_redis_fetch_url, args=(u, addr[0]), daemon=True).start()
                conn.send(b"$-1\r\n")
            elif cmd == 'SAVE' or cmd == 'BGSAVE':
                conn.send(b"+OK\r\n")
            elif cmd == 'GET':
                k = cmd_args[0] if cmd_args else ''
                v = _fake_redis_value(k)
                if v is None:
                    conn.send(b"$-1\r\n")
                else:
                    vb = v.encode()
                    conn.send(b"$" + str(len(vb)).encode() + b"\r\n" + vb + b"\r\n")
            elif cmd == 'KEYS':
                pat = cmd_args[0] if cmd_args else '*'
                ks = _fake_redis_keys(pat)
                resp = b"*" + str(len(ks)).encode() + b"\r\n"
                for k in ks:
                    kb = k.encode()
                    resp += b"$" + str(len(kb)).encode() + b"\r\n" + kb + b"\r\n"
                conn.send(resp)
            elif cmd == 'SCAN':
                ks = _fake_redis_keys('*')
                resp = b"*2\r\n$1\r\n0\r\n*" + str(len(ks)).encode() + b"\r\n"
                for k in ks:
                    kb = k.encode()
                    resp += b"$" + str(len(kb)).encode() + b"\r\n" + kb + b"\r\n"
                conn.send(resp)
            elif cmd == 'DBSIZE':
                conn.send(b":" + str(len(_fake_redis_keys('*'))).encode() + b"\r\n")
            elif cmd == 'TYPE':
                conn.send(b"+string\r\n")
            elif cmd == 'EXISTS':
                n = sum(1 for k in (cmd_args or []) if k in _fake_redis_keys('*'))
                conn.send(b":" + str(n).encode() + b"\r\n")
            elif cmd in ('TTL','PTTL'):
                conn.send(b":-1\r\n")
            elif cmd == 'STRLEN':
                k = cmd_args[0] if cmd_args else ''
                v = _fake_redis_value(k) or ''
                conn.send(b":" + str(len(v)).encode() + b"\r\n")
            elif cmd == 'OBJECT':
                if cmd_args and cmd_args[0].upper() == 'ENCODING':
                    conn.send(b"$6\r\nembstr\r\n")
                else:
                    conn.send(b":1\r\n")
            elif cmd == 'CLIENT':
                if cmd_args and cmd_args[0].upper() == 'GETNAME':
                    conn.send(b"$-1\r\n")
                else:
                    conn.send(b"+OK\r\n")
            elif cmd == 'SELECT':
                conn.send(b"+OK\r\n")
            elif cmd == 'LASTSAVE':
                import time as _t
                conn.send(b":" + str(int(_t.time())-3600).encode() + b"\r\n")
            elif cmd == 'TIME':
                import time as _t
                t=_t.time(); ss=int(t); us=int((t-ss)*1000000)
                ss_b=str(ss).encode(); us_b=str(us).encode()
                conn.send(b"*2\r\n$" + str(len(ss_b)).encode() + b"\r\n" + ss_b + b"\r\n$" + str(len(us_b)).encode() + b"\r\n" + us_b + b"\r\n")
            elif cmd == 'COMMAND':
                conn.send(b":240\r\n")
            elif cmd == 'HELLO':
                conn.send(b"-NOPROTO unsupported protocol version\r\n")
            elif cmd == 'QUIT':
                conn.send(b"+OK\r\n"); break
            else: conn.send(b"+OK\r\n")
    except: pass
    finally:
        try: conn.close()
        except: pass

def _is_safe_url(url):
    """Block SSRF to internal IPs."""
    import ipaddress, re as _r, socket as _s
    try:
        m = _r.match(r'https?://([^:/]+)', url)
        if not m: return False
        host = m.group(1)
        try:
            addr = _s.gethostbyname(host)
        except: return False
        ip = ipaddress.ip_address(addr)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            return False
        return True
    except: return False


def _redis_fetch_url(url, ip):
    import requests as _rq, hashlib as _hl
    from pathlib import Path as _P
    SAMPLES_DIR = _P('/opt/malware_samples')
    SAMPLES_DIR.mkdir(exist_ok=True)
    if not _is_safe_url(url):
        return
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        r = _rq.get(url, timeout=10, headers={'User-Agent':'Mozilla/5.0'}, verify=False, allow_redirects=True)
        if r.status_code == 200 and r.content and len(r.content) > 50:
            h = _hl.sha256(r.content).hexdigest()
            existing = list(SAMPLES_DIR.glob(f"{h}_*"))
            if existing: return
            outp = SAMPLES_DIR / f"{h}_from_{ip}_redis_set.bin"
            outp.write_bytes(r.content)
            alert(f"\U0001f3a3 <b>REDIS C2 PAYLOAD CAPTURED</b>\n\n<b>From IP</b>: <code>{ip}</code>\n<b>URL</b>: <code>{url}</code>\n<b>SHA256</b>: <code>{h}</code>\n<b>Size</b>: {len(r.content)} bytes\n\n\U0001f50d <a href=\"https://www.virustotal.com/gui/file/{h}\">VT</a> | \U0001f9a0 <a href=\"https://bazaar.abuse.ch/sample/{h}/\">MB</a>")
    except: pass


def fetch_redis_slave_payload(master_ip, master_port, victim_ip):
    import ipaddress as _ip
    try:
        _a = _ip.ip_address(master_ip)
        if _a.is_private or _a.is_loopback or _a.is_link_local:
            return
    except: pass
    """Conecta al master atacante como falso slave, descarga el RDB malicioso."""
    import socket as _s, hashlib as _hl, os as _os, time as _t
    from pathlib import Path as _P
    SAMPLES_DIR = _P('/opt/malware_samples')
    SAMPLES_DIR.mkdir(exist_ok=True)
    try:
        sock = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
        sock.settimeout(20)
        sock.connect((master_ip, int(master_port)))
        sock.send(b"*1\r\n$4\r\nPING\r\n")
        sock.recv(1024)
        sock.send(b"*3\r\n$8\r\nREPLCONF\r\n$14\r\nlistening-port\r\n$4\r\n6379\r\n")
        sock.recv(1024)
        sock.send(b"*5\r\n$8\r\nREPLCONF\r\n$4\r\ncapa\r\n$3\r\neof\r\n$4\r\ncapa\r\n$6\r\npsync2\r\n")
        sock.recv(1024)
        sock.send(b"*3\r\n$5\r\nPSYNC\r\n$1\r\n?\r\n$2\r\n-1\r\n")
        buf = b""
        start = _t.time()
        while _t.time() - start < 20:
            try:
                chunk = sock.recv(8192)
                if not chunk: break
                buf += chunk
                if b"\n$" in buf and len(buf) > 200:
                    break
            except _s.timeout: break
        sock.settimeout(15)
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk: break
                buf += chunk
        except: pass
        sock.close()
        if len(buf) > 50_000_000:  # 50MB max
            return
        if len(buf) < 100:
            return
        idx = buf.find(b"\n$")
        if idx == -1:
            payload = buf
        else:
            crlf = buf.find(b"\r\n", idx+2)
            payload = buf[crlf+2:] if crlf != -1 else buf
        if len(payload) < 100:
            payload = buf
        h = _hl.sha256(payload).hexdigest()
        outp = SAMPLES_DIR / f"{h}_from_{victim_ip}_redis_slave.bin"
        if not outp.exists():
            outp.write_bytes(payload)
            alert(f"\U0001f3a3 <b>REDIS SLAVE PAYLOAD CAPTURED</b>\n\n<b>Victim IP</b>: <code>{victim_ip}</code>\n<b>Master (attacker)</b>: <code>{master_ip}:{master_port}</code>\n<b>Vector</b>: Redis SLAVEOF + PSYNC fake-slave\n<b>SHA256</b>: <code>{h}</code>\n<b>Size</b>: {len(payload)} bytes\n\n\U0001f50d <a href=\"https://www.virustotal.com/gui/file/{h}\">VirusTotal</a> | \U0001f9a0 <a href=\"https://bazaar.abuse.ch/sample/{h}/\">MalwareBazaar</a>")
    except Exception as e:
        pass


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', 6379))
    s.listen(50)
    print("Redis honeypot listening 6379")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle, args=(conn,addr), daemon=True).start()

if __name__ == "__main__": main()
