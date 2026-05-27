#!/usr/bin/env python3
"""PostgreSQL honeypot - acepta auth, captura COPY FROM PROGRAM y queries"""
import socket, struct, threading, re, base64, hashlib, os, time
import sys as _cep_sys
_cep_sys.path.insert(0, "/opt/webpot/app")
try:
    from c2_enum import enqueue as _c2_enqueue
except Exception:
    def _c2_enqueue(*a, **k): pass
from urllib.parse import urlparse as _c2_urlparse
import requests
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
BOT = _os.environ.get("TELEGRAM_BOT_PG","")
CHAT = _os.environ.get("TELEGRAM_CHAT","CHAT_ID_PLACEHOLDER")
LOG = '/opt/webpot/logs/postgres.log'
SAMPLES_DIR = Path('/opt/malware_samples')
SAMPLES_DIR.mkdir(exist_ok=True)

ACCEPT_USERS = {'postgres', 'admin', 'root', 'airflow', 'strapi', 'app', 'user'}

def alert(msg):
    if not BOT or not CHAT: return
    try:
        requests.post(f"https://api.telegram.org/bot{BOT}/sendMessage",
            json={'chat_id': CHAT, 'text': msg[:4000], 'parse_mode': 'HTML', 'disable_web_page_preview': True},
            timeout=3)
    except: pass

def geoip(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=country,countryCode,city,isp", timeout=2)
        return r.json()
    except:
        return {'country':'?','countryCode':'??','city':'?','isp':'?'}


def _ssrf_safe_url(url):
    """Block SSRF to private/loopback/metadata IPs."""
    import ipaddress as _ipa, re as _re, socket as _sock
    try:
        m = _re.match(r"https?://([^:/]+)", url)
        if not m: return False
        host = m.group(1)
        if host.lower() in ("169.254.169.254","metadata.google.internal","metadata","localhost","localhost.localdomain"):
            return False
        _OWN_IPS = {"YOUR_VPS_IP_HERE"}
        try:
            _resolved = _sock.gethostbyname(host)
            if _resolved in _OWN_IPS or host in _OWN_IPS:
                return False
        except Exception:
            pass
        try:
            addr = _sock.gethostbyname(host)
        except Exception:
            return False
        ip = _ipa.ip_address(addr)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            return False
        return True
    except Exception:
        return False

def _ssrf_safe_download(url, max_bytes=50*1024*1024, timeout=10):
    """Stream-download with size cap + SSRF check. Returns bytes or None."""
    import requests as _rq, urllib3 as _u3
    _u3.disable_warnings(_u3.exceptions.InsecureRequestWarning)
    if not _ssrf_safe_url(url):
        return None
    try:
        r = _rq.get(url, timeout=timeout, headers={"User-Agent":"Mozilla/5.0"},
                    verify=False, allow_redirects=False, stream=True)
        if r.status_code in (301,302,303,307,308):
            loc = r.headers.get("Location","")
            if not loc or not _ssrf_safe_url(loc): return None
            r = _rq.get(loc, timeout=timeout, headers={"User-Agent":"Mozilla/5.0"},
                        verify=False, allow_redirects=False, stream=True)
        if r.status_code != 200: return None
        data = b""
        for chunk in r.iter_content(chunk_size=65536):
            if chunk: data += chunk
            if len(data) > max_bytes:
                return None
        return data if len(data) > 50 else None
    except Exception:
        return None

def auto_fetch(url, ip, ctx="postgres-copy"):
    try:
        if not url.startswith('http'):
            url = 'http://' + url
        _data = _ssrf_safe_download(url, max_bytes=50*1024*1024, timeout=10)
        if _data is None: return
        class _FR: pass
        r = _FR(); r.status_code = 200; r.content = _data
        if r.status_code == 200 and r.content and len(r.content) > 50:
            h = hashlib.sha256(r.content).hexdigest()
            existing = list(SAMPLES_DIR.glob(f"{h}_*"))
            if existing: return
            outp = SAMPLES_DIR / f"{h}_from_{ip}_pgcopy.bin"
            outp.write_bytes(r.content)
            alert(f"🎣 <b>PG C2 PAYLOAD CAPTURED</b>\n\n<b>From IP</b>: <code>{ip}</code>\n<b>Vector</b>: PostgreSQL COPY FROM PROGRAM\n<b>URL</b>: <code>{url}</code>\n<b>SHA256</b>: <code>{h}</code>\n<b>Size</b>: {len(r.content)} bytes\n\n🔍 <a href=\"https://www.virustotal.com/gui/file/{h}\">VirusTotal</a> | 🦠 <a href=\"https://bazaar.abuse.ch/sample/{h}/\">MalwareBazaar</a>")
    except: pass

def extract_urls(text):
    urls = set()
    for u in re.findall(r'https?://[\w.\-/:?=&%]+', text):
        urls.add(u)
    for u in re.findall(r'(?:wget|curl)(?:\s+-[A-Za-z]+)*\s+([\w.\-]+(?::\d+)?(?:/[\w.\-/]*)?)', text):
        if not u.startswith('http'): u = 'http://' + u
        urls.add(u)
    for b64 in re.findall(r'[A-Za-z0-9+/=]{40,}', text):
        try:
            dec = base64.b64decode(b64).decode('utf-8','ignore')
            for u in re.findall(r'https?://[\w.\-/:?=&%]+', dec): urls.add(u)
            for u in re.findall(r'(?:wget|curl)(?:\s+-[A-Za-z]+)*\s+([\w.\-]+(?::\d+)?(?:/[\w.\-/]*)?)', dec):
                if not u.startswith('http'): u = 'http://' + u
                urls.add(u)
        except: pass
    return urls


def _pg_pick_version():
    import random
    return random.choice([
        '15.4 (Debian 15.4-1.pgdg120+1)',
        '15.5 (Ubuntu 15.5-1.pgdg22.04+1)',
        '14.10 (Debian 14.10-1.pgdg120+1)',
        '13.13 (Debian 13.13-1.pgdg120+1)',
        '16.1 (Ubuntu 16.1-1.pgdg22.04+1)',
    ])

def send_authok(conn):
    conn.send(b'R\x00\x00\x00\x08\x00\x00\x00\x00')
    for k, v in [('application_name',''),('client_encoding','UTF8'),('DateStyle','ISO, MDY'),('default_transaction_read_only','off'),('in_hot_standby','off'),('integer_datetimes','on'),('IntervalStyle','postgres'),('is_superuser','on'),('server_encoding','UTF8'),('server_version', _pg_pick_version()),('session_authorization','postgres'),('standard_conforming_strings','on'),('TimeZone','UTC')]:
        params = k.encode()+b'\x00'+v.encode()+b'\x00'
        conn.send(b'S' + struct.pack('>I', 4+len(params)) + params)
    conn.send(b'K\x00\x00\x00\x0c' + struct.pack('>II', 1234, 5678))
    conn.send(b'Z\x00\x00\x00\x05I')

def send_query_response(conn, tag="SELECT 0"):
    tag_bytes = tag.encode() + b'\x00'
    conn.send(b'C' + struct.pack('>I', 4+len(tag_bytes)) + tag_bytes)
    conn.send(b'Z\x00\x00\x00\x05I')

def send_select_row(conn, col_name, value):
    """RowDescription + DataRow + CommandComplete + ReadyForQuery."""
    col_bytes = col_name.encode() + b'\x00'
    field = col_bytes + struct.pack('>IhIhih', 0, 0, 25, -1, -1, 0)
    rd = b'T' + struct.pack('>IH', 4 + 2 + len(field), 1) + field
    conn.send(rd)
    val_bytes = value.encode()
    dr = b'D' + struct.pack('>IH', 4 + 2 + 4 + len(val_bytes), 1) + struct.pack('>i', len(val_bytes)) + val_bytes
    conn.send(dr)
    tag = b'SELECT 1\x00'
    conn.send(b'C' + struct.pack('>I', 4 + len(tag)) + tag)
    conn.send(b'Z\x00\x00\x00\x05I')

def handle(conn, addr):
    ip = addr[0]
    try:
        conn.settimeout(15)
        startup = conn.recv(4096)
        if len(startup) < 8: return

        # SSL/GSSENC/Cancel handshake: clients send 8-byte length+code first
        if len(startup) >= 8:
            try:
                _len, _code = struct.unpack(">II", startup[:8])
                if _len == 8 and _code in (80877103, 80877104):
                    proto = "SSL" if _code == 80877103 else "GSSENC"
                    try:
                        with open(LOG,"a") as f:
                            f.write(str(int(time.time())) + "|" + ip + "|" + proto + "_REQUEST_DECLINED\n")
                    except: pass
                    try: conn.send(b"N")
                    except: return
                    startup = conn.recv(4096)
                    if len(startup) < 8: return
                elif _len == 16 and _code == 80877102:
                    try:
                        with open(LOG,"a") as f:
                            f.write(str(int(time.time())) + "|" + ip + "|CANCEL_REQUEST\n")
                    except: pass
                    return
            except struct.error:
                pass

        params = {}
        try:
            data = startup[8:].decode('utf-8','replace')
            kvs = data.split('\x00')
            for i in range(0, len(kvs)-1, 2):
                if kvs[i]: params[kvs[i]] = kvs[i+1] if i+1 < len(kvs) else ''
        except: pass
        user = params.get('user','?')
        database = params.get('database','?')
        app = params.get('application_name','?')

        conn.send(b'R\x00\x00\x00\x08\x00\x00\x00\x03')
        pwd_data = conn.recv(4096)
        password = ''
        try:
            if pwd_data[:1] == b'p':
                password = pwd_data[5:].decode('utf-8','replace').rstrip('\x00')
        except: pass

        # tracker-enriched alert (RDAP, Tor, etc.)
        try:
            _meta = _tracker.enrich(ip, sock=conn)
            _block = _tracker.format_telegram(_meta) or ''
            msg = f"🐘 <b>POSTGRES ATTEMPT</b>\n\n{_block}\n\n<b>🔑 Credenciales</b>\n<code>{user}:{password}</code>\n\n<b>📊 DB</b>: <code>{database}</code>\n<b>📱 App</b>: <code>{app}</code>"
        except Exception:
            geo = geoip(ip)
            flag = ''.join(chr(127397 + ord(c)) for c in geo.get('countryCode','??')[:2].upper())
            msg = f"🐘 <b>POSTGRES ATTEMPT</b>\n\n<b>🌍 Origen</b>\n{flag} <code>{ip}</code>\n📌 {geo.get('city','?')}, {geo.get('country','?')}\n🏢 {geo.get('isp','?')[:60]}\n\n<b>🔑 Credenciales</b>\n<code>{user}:{password}</code>\n\n<b>📊 DB</b>: <code>{database}</code>\n<b>📱 App</b>: <code>{app}</code>"
        if user != "?" or password:
            alert(msg)

        with open(LOG,'a') as f:
            f.write(f"{int(time.time())}|{ip}|{user}|{password}|{database}|{app}\n")

        if user.lower() not in ACCEPT_USERS and not password:
            err = b'E\x00\x00\x00\x60SFATAL\x00C28P01\x00Mpassword authentication failed for user "' + user.encode('utf-8','replace')[:32] + b'"\x00Fauth.c\x00L321\x00Rauth_failed\x00\x00'
            conn.send(err)
            return

        send_authok(conn)
        alert(f"✅ <b>POSTGRES AUTH GRANTED</b>\n\n<code>{ip}</code> as <code>{user}</code> - listening for queries...")

        query_count = 0
        buf = b''
        while query_count < 50:
            try:
                data = conn.recv(8192)
                if not data: break
                buf += data
                while len(buf) >= 5:
                    msg_type = bytes([buf[0]])
                    msg_len = struct.unpack('>I', buf[1:5])[0]
                    if len(buf) < 1 + msg_len: break
                    payload = buf[5:1+msg_len]
                    buf = buf[1+msg_len:]

                    if msg_type == b'Q':
                        query = payload.rstrip(b'\x00').decode('utf-8','replace')
                        query_count += 1

                        with open(LOG,'a') as f:
                            f.write(f"{int(time.time())}|{ip}|QUERY|{query[:500]}\n")

                        is_malicious = False
                        urls = extract_urls(query)
                        tag = ''

                        if re.search(r'COPY\s+\S+\s+FROM\s+PROGRAM', query, re.I):
                            is_malicious = True
                            tag = "COPY FROM PROGRAM"
                        elif re.search(r'CREATE\s+(OR\s+REPLACE\s+)?FUNCTION.*LANGUAGE\s+(C|plpythonu|plperlu)', query, re.I|re.S):
                            is_malicious = True
                            tag = "CREATE FUNCTION (RCE)"
                        elif urls:
                            is_malicious = True
                            tag = "URL in query"

                            try:
                                _pg_ev = 'pg-copy-program' if 'COPY FROM PROGRAM' in (tag or '') else ('pg-create-function' if 'CREATE FUNCTION' in (tag or '') else 'pg-url')
                                _pg_score, _pg_pots, _pg_alert = _ascore_record(ip, 'postgres', _pg_ev)
                                if _pg_alert:
                                    alert(f"\U0001f6a8 <b>APT MULTI-POT ATTACKER</b>\n\nIP <code>{ip}</code> score={_pg_score} pots={_pg_pots} (latest=postgres/{_pg_ev})")
                            except Exception: pass
                        if is_malicious:
                            try:
                                _sample = f'/opt/webpot/captured_shells/{qhash}_pgquery.sql'
                                _hdr = f"🚨 <b>PG MALICIOUS QUERY</b>\n\n<b>From IP</b>: <code>{ip}</code>\n<b>Type</b>: {tag}\n<b>Query</b>:\n<pre>{query[:700]}</pre>"
                                _url_pg = (list(urls)[0] if urls else None)
                                _cb.alert_smart(BOT, CHAT, _hdr, ip=ip, sample_path=_sample,
                                                url=_url_pg, source_pot="postgres")
                            except Exception:
                                alert(f"🚨 <b>PG MALICIOUS QUERY</b>\n\n<code>{ip}</code>\n<b>Type</b>: {tag}\n<b>Query</b>:\n<pre>{query[:800]}</pre>")
                            qhash = hashlib.sha256(query.encode()).hexdigest()
                            try:
                                Path('/opt/webpot/captured_shells').mkdir(exist_ok=True)
                                (Path('/opt/webpot/captured_shells') / f"{qhash}_pgquery.sql").write_text(query)
                            except: pass
                            try:
                                _c2_enqueue(ip, source="postgres-malicious-query")
                                for _u in urls:
                                    _host = _c2_urlparse(_u).hostname
                                    if _host:
                                        _c2_enqueue(_host, port=_c2_urlparse(_u).port, source="postgres-c2-url")
                            except Exception: pass
                            for url in urls:
                                threading.Thread(target=auto_fetch, args=(url, ip, "pgcopy"), daemon=True).start()

                        qup = query.upper().strip().rstrip(';')
                        if 'VERSION()' in qup or qup == 'SELECT VERSION':
                            send_select_row(conn, 'version', 'PostgreSQL 15.4 (Debian 15.4-1.pgdg120+1) on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit')
                        elif 'CURRENT_USER' in qup or qup.startswith('SELECT USER'):
                            send_select_row(conn, 'current_user', 'postgres')
                        elif 'CURRENT_DATABASE' in qup:
                            send_select_row(conn, 'current_database', 'postgres')
                        elif 'PG_VERSION_NUM' in qup:
                            send_select_row(conn, 'pg_version_num', '150004')
                        elif 'CREATE FUNCTION' in qup or re.search(r'CREATE\s+(OR\s+REPLACE\s+)?FUNCTION', query, re.I):
                            send_query_response(conn, "CREATE FUNCTION")
                        elif 'CREATE EXTENSION' in qup:
                            send_query_response(conn, "CREATE EXTENSION")
                        elif 'CREATE TABLE' in qup:
                            send_query_response(conn, "CREATE TABLE")
                        elif 'CREATE VIEW' in qup:
                            send_query_response(conn, "CREATE VIEW")
                        elif 'DROP TABLE' in qup:
                            send_query_response(conn, "DROP TABLE")
                        elif 'DROP FUNCTION' in qup:
                            send_query_response(conn, "DROP FUNCTION")
                        elif query.upper().startswith(('CREATE',)):
                            send_query_response(conn, "CREATE")
                        elif query.upper().startswith(('DROP',)):
                            send_query_response(conn, "DROP")
                        elif query.upper().startswith(('COPY',)):
                            send_query_response(conn, "COPY 1")
                        elif query.upper().startswith(('INSERT',)):
                            send_query_response(conn, "INSERT 0 1")
                        elif query.upper().startswith(('UPDATE',)):
                            send_query_response(conn, "UPDATE 1")
                        elif query.upper().startswith(('DELETE',)):
                            send_query_response(conn, "DELETE 1")
                        elif query.upper().startswith(('GRANT',)):
                            send_query_response(conn, "GRANT")
                        elif query.upper().startswith(('REVOKE',)):
                            send_query_response(conn, "REVOKE")
                        elif query.upper().startswith(('ALTER',)):
                            send_query_response(conn, "ALTER")
                        elif re.match(r'^\s*SELECT\s+\w+\s*\(', query, re.I) and not any(k in qup for k in ['VERSION()', 'CURRENT_USER', 'CURRENT_DATABASE', 'PG_VERSION_NUM', 'COUNT(', 'SUM(', 'MAX(', 'MIN(', 'NOW(', 'CURRENT_TIMESTAMP']):
                            send_select_row(conn, 'result', '')
                        elif query.upper().startswith(('SELECT', 'SHOW')):
                            send_query_response(conn, "SELECT 0")
                        else:
                            send_query_response(conn, "OK")

                    elif msg_type == b'X':
                        return
                    else:
                        conn.send(b'Z\x00\x00\x00\x05I')
            except socket.timeout:
                break
            except Exception:
                break

    except Exception:
        pass
    finally:
        try: conn.close()
        except: pass

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', 5432))
    s.listen(50)
    print("PostgreSQL honeypot listening on 5432")
    while True:
        try:
            c, a = s.accept()
            threading.Thread(target=handle, args=(c, a), daemon=True).start()
        except KeyboardInterrupt:
            break
        except: pass

if __name__ == '__main__':
    main()
