#!/usr/bin/env python3
"""Docker API honeypot — fake Engine REST API for cryptominer captures"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json, time, requests, threading, hashlib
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
BOT = _os.environ.get("TELEGRAM_BOT_DOCKER","")
CHAT = _os.environ.get("TELEGRAM_CHAT","CHAT_ID_PLACEHOLDER")
LOG = Path("/opt/webpot/logs/docker.log")
LOG.parent.mkdir(parents=True, exist_ok=True)
SHELLS_DIR = Path("/opt/webpot/captured_shells")
SHELLS_DIR.mkdir(parents=True, exist_ok=True)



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

def enriched_alert(prefix, ip, extra):
    """Tracker-enriched alert. Docker is HTTP so no raw socket avail here."""
    try:
        meta = _tracker.enrich(ip)
        block = _tracker.format_telegram(meta) or ''
        if block:
            return f"{prefix}\n\n{block}\n\n{extra}"
    except Exception:
        pass
    geo = geoip(ip)
    flag = FLAGS.get(geo['cc'],'🏴')
    isp_lower = (geo.get('isp','') or '').lower()
    org_check = isp_lower + ' ' + (geo.get('asn','') or '').lower()
    if any(x in org_check for x in VPN_KEYS):
        tag = "⚠️ <b>VPN/Proxy</b>"
    elif any(x in org_check for x in HOST_KEYS):
        tag = "☁️ <b>Hosting/Cloud</b>"
    else:
        tag = "🏠 <b>RESIDENTIAL</b>"
    msg = f"{prefix}\n\n<b>🌍 Origen</b>\n{flag} <code>{ip}</code>\n📌 {geo['city']}, {geo['country']}\n🏢 {geo['isp'][:60]}\n🔢 {geo['asn']}\n{tag}\n\n{extra}"
    return msg



def _ssrf_safe_url(url):
    """Block SSRF to private/loopback/metadata IPs."""
    import ipaddress as _ipa, re as _re, socket as _sock
    try:
        m = _re.match(r"https?://([^:/]+)", url)
        if not m: return False
        host = m.group(1)
        # block obvious metadata endpoints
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
            # validate Location header before following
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

def auto_fetch_c2(body, ip):
    """Auto-descarga URLs en payloads + base64 decoded + wget/curl sin scheme"""
    import re, base64, hashlib, os
    urls = set()

    def extract_from(text):
        for u in re.findall(r'https?://[\w.\-/:]+', text):
            urls.add(u)
        for u in re.findall(r'(?:wget|curl)(?:\s+-[A-Za-z]+)*\s+([\w.\-]+(?::\d+)?(?:/[\w.\-/]*)?)', text):
            if u.startswith('http'):
                urls.add(u)
            else:
                urls.add('http://' + u)

    extract_from(body)
    for b64 in re.findall(r'[A-Za-z0-9+/=]{40,}', body):
        try:
            dec = base64.b64decode(b64).decode('utf-8','ignore')
            extract_from(dec)
        except:
            pass

    os.makedirs('/opt/malware_samples', exist_ok=True)
    for url in urls:
        try:
            _data = _ssrf_safe_download(url, max_bytes=50*1024*1024, timeout=10)
            if _data is None: continue
            class _FR: pass
            r = _FR(); r.status_code = 200; r.content = _data
            if r.status_code == 200 and r.content and len(r.content) > 50:
                h = hashlib.sha256(r.content).hexdigest()
                outpath = f"/opt/malware_samples/{h}_from_{ip}.bin"
                if not os.path.exists(outpath):
                    with open(outpath,'wb') as f: f.write(r.content)
                    alert(f"\U0001f3a3 <b>C2 PAYLOAD CAPTURED</b>\n\n<b>From IP</b>: <code>{ip}</code>\n<b>URL</b>: <code>{url}</code>\n<b>SHA256</b>: <code>{h}</code>\n<b>Size</b>: {len(r.content)} bytes\n\n\U0001f50d <a href=\"https://www.virustotal.com/gui/file/{h}\">VirusTotal</a> | \U0001f9a0 <a href=\"https://bazaar.abuse.ch/sample/{h}/\">MalwareBazaar</a>")
        except Exception as e:
            pass

def alert(msg):
    try: requests.post(f"https://api.telegram.org/bot{BOT}/sendMessage",
        json={'chat_id':CHAT,'text':msg[:4000],'parse_mode':'HTML','disable_web_page_preview':True}, timeout=3)
    except: pass



import random as _rnd
import io as _io
import tarfile as _tf

def _hex(n):
    return "".join(_rnd.choices("0123456789abcdef", k=n))

def _valid_engine_id():
    # Real format: 12 groups of 4 hex
    return ":".join(_hex(4) for _ in range(12))

def _valid_container_id():
    return _hex(64)

def _valid_image_id():
    return "sha256:" + _hex(64)

def _valid_exec_id():
    return _hex(64)

def _parse_dockerfile_from_tar(raw_bytes):
    """Extract Dockerfile content from a docker /build tar payload."""
    try:
        bio = _io.BytesIO(raw_bytes)
        with _tf.open(fileobj=bio, mode="r:*") as tf:
            for member in tf.getmembers():
                if member.name.lower() in ("dockerfile", "./dockerfile") and member.isfile():
                    f = tf.extractfile(member)
                    if f:
                        return f.read().decode("utf-8", errors="replace")
    except Exception:
        pass
    return ""

class DockerHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args): pass

    def _log(self, body=None):
        entry = {'ts':int(time.time()),'ip':self.client_address[0],
                'method':self.command,'path':self.path,
                'headers':dict(self.headers),'body':(body or '')[:2000]}
        with open(LOG,'a') as f: f.write(json.dumps(entry)+'\n')

    def _send(self, code, data, ctype='application/json'):
        body = json.dumps(data).encode() if isinstance(data, dict) or isinstance(data, list) else (data.encode() if isinstance(data,str) else data)
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Server', 'Docker/24.0.7 (linux)')
        self.send_header('Api-Version', '1.43')
        self.send_header('Docker-Experimental', 'false')
        self.send_header('Ostype', 'linux')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._log()
        ip = self.client_address[0]
        path = self.path.split('?')[0]

        # GET no alerta — solo log

        if path == '/version' or path.startswith('/v') and path.endswith('/version'):
            self._send(200, {
                "Platform":{"Name":"Docker Engine - Community"},
                "Components":[
                    {"Name":"Engine","Version":"24.0.7","Details":{"ApiVersion":"1.43","Arch":"amd64","BuildTime":"2024-01-15T18:18:20.000000000+00:00","Experimental":"false","GitCommit":"311b9ff","GoVersion":"go1.20.10","KernelVersion":"5.15.0-91-generic","MinAPIVersion":"1.12","Os":"linux"}},
                    {"Name":"containerd","Version":"1.6.27","Details":{"GitCommit":"a1496014c916f9e62104b33d1bb5bd03b0858e59"}},
                    {"Name":"runc","Version":"1.1.10","Details":{"GitCommit":"v1.1.10-0-g18a0cb0"}},
                    {"Name":"docker-init","Version":"0.19.0","Details":{"GitCommit":"de40ad0"}}
                ],
                "Version":"24.0.7","ApiVersion":"1.43","MinAPIVersion":"1.12","GitCommit":"311b9ff",
                "GoVersion":"go1.20.10","Os":"linux","Arch":"amd64","KernelVersion":"5.15.0-91-generic"
            })
        elif path == '/info' or path.endswith('/info'):
            self._send(200, {
                "ID": _valid_engine_id(),
                "Containers": _rnd.randint(3, 8),
                "ContainersRunning": _rnd.randint(2, 6),
                "ContainersPaused": 0,
                "ContainersStopped": _rnd.randint(0, 3),
                "Images": _rnd.randint(8, 22),
                "OperatingSystem": "Ubuntu 22.04.4 LTS",
                "OSType": "linux",
                "Architecture": "x86_64",
                "NCPU": _rnd.choice([4, 8, 16, 24, 36]),
                "MemTotal": _rnd.choice([8589934592, 17179869184, 34359738368, 68719476736, 134710501376]),
                "DockerRootDir": "/var/lib/docker",
                "Name": "SolwareErp",
                "ServerVersion": "24.0.7",
                "KernelVersion": "5.15.0-91-generic"
            })
        elif '/containers/json' in path:
            _uptime = lambda: f"Up {_rnd.randint(2, 60)} days"
            self._send(200, [
                {"Id": _hex(64), "Names":["/web-prod"], "Image":"nginx:alpine",
                 "ImageID": _valid_image_id(), "Command":"nginx -g daemon off;",
                 "State":"running", "Status": _uptime(),
                 "Ports":[{"PrivatePort":80,"PublicPort":80,"Type":"tcp"}]},
                {"Id": _hex(64), "Names":["/db"], "Image":"mysql:8.0",
                 "ImageID": _valid_image_id(), "Command":"mysqld",
                 "State":"running", "Status": _uptime(),
                 "Ports":[{"PrivatePort":3306,"PublicPort":3306,"Type":"tcp"}]},
                {"Id": _hex(64), "Names":["/cache"], "Image":"redis:6.0",
                 "ImageID": _valid_image_id(), "Command":"redis-server",
                 "State":"running", "Status": _uptime(),
                 "Ports":[{"PrivatePort":6379,"PublicPort":6379,"Type":"tcp"}]}
            ])
        elif '/images/json' in path:
            self._send(200, [
                {"Id": _valid_image_id(), "RepoTags":["nginx:alpine"],   "Created":1700000000,"Size":40548320},
                {"Id": _valid_image_id(), "RepoTags":["mysql:8.0"],      "Created":1700000000,"Size":521232480},
                {"Id": _valid_image_id(), "RepoTags":["redis:6.0"],      "Created":1700000000,"Size":113152120},
                {"Id": _valid_image_id(), "RepoTags":["ubuntu:22.04"],   "Created":1700000000,"Size":77840000}
            ])
        elif '/networks' in path:
            self._send(200, [{"Name":"bridge","Id":"abc","Scope":"local","Driver":"bridge"}])
        elif '/volumes' in path:
            self._send(200, {"Volumes":[],"Warnings":None})
        elif '/containers/' in path and '/logs' in path:
            # Real Docker returns multiplexed stream; we send a plausible nginx access log snippet
            fake_log = '172.17.0.1 - - [' + time.strftime('%d/%b/%Y:%H:%M:%S +0000') + '] "GET / HTTP/1.1" 200 612 "-" "Mozilla/5.0"\n'
            fake_log += '172.17.0.1 - - [' + time.strftime('%d/%b/%Y:%H:%M:%S +0000') + '] "GET /favicon.ico HTTP/1.1" 404 197 "-" "Mozilla/5.0"\n'
            self._send(200, fake_log, 'application/vnd.docker.raw-stream')
        elif '/containers/' in path and ('/stats' in path or '/top' in path):
            self._send(200, {"read":"2024-01-01T00:00:00Z","cpu_stats":{"cpu_usage":{"total_usage":1000000}}})
        elif path == '/_ping':
            self._send(200, "OK", 'text/plain')
        else:
            self._send(404, {"message":"page not found"})

    def do_POST(self):
        clen = int(self.headers.get('Content-Length','0') or 0)
        raw = self.rfile.read(clen) if clen > 0 else b''
        body = raw.decode('utf-8', errors='replace')
        self._log(body)
        ip = self.client_address[0]
        path = self.path.split('?')[0]

        # Guardar body si grande (puede ser payload)
        if len(raw) > 100:
            h = hashlib.sha256(raw).hexdigest()
            with open(SHELLS_DIR / f"{h}_docker_body.bin", 'wb') as f: f.write(raw)

        # EXPLOIT ALERTS para endpoints peligrosos
        if '/containers/create' in path or '/exec' in path or '/images/create' in path:
            try:
                _d_score, _d_pots, _d_alert = _ascore_record(ip, 'docker', 'docker-exec')
                if _d_alert:
                    alert(f"\U0001f6a8 <b>APT MULTI-POT ATTACKER</b>\n\nIP <code>{ip}</code> score={_d_score} pots={_d_pots} (latest=docker/exec)")
            except Exception: pass
            _c2_enqueue(ip, source="docker-exploit"); threading.Thread(target=auto_fetch_c2,args=(body,ip),daemon=True).start()
            # Save body to a file so MB-submit / decode buttons can find it
            try:
                _h = hashlib.sha256(raw).hexdigest() if raw else ""
                _sample = str(SHELLS_DIR / (_h + "_docker_body.bin")) if _h else ""
                _hdr = f"🚨 <b>DOCKER EXPLOIT</b>\n\n<b>From IP</b>: <code>{ip}</code>\n<b>⚡ POST</b> <code>{self.path[:200]}</code>\n\n<b>📦 Body</b>\n<pre>{body[:1000]}</pre>"
                _u = ""
                import re as _re_d
                for _m in _re_d.findall(r"https?://[\w.\-/:?=&%]+", body or ""):
                    _u = _m; break
                _cb.alert_smart(BOT, CHAT, _hdr, ip=ip, sample_path=_sample, url=_u, source_pot="docker")
            except Exception:
                alert(enriched_alert("🚨 <b>DOCKER EXPLOIT</b>", ip, f"<b>⚡ POST</b>\n<code>{self.path[:200]}</code>\n\n<b>📦 Body</b>\n<pre>{body[:1200]}</pre>")[:4000])
        # POST genéricos no alerta — solo log

        if '/containers/create' in path:
            self._send(201, {"Id": _valid_container_id(), "Warnings": []})
        elif '/containers/' in path and '/start' in path:
            self._send(204, '')
        elif '/containers/' in path and '/exec' in path:
            self._send(201, {"Id": _valid_exec_id()})
        elif '/exec/' in path and '/start' in path:
            self._send(200, "")
        elif '/images/create' in path:
            self._send(200, '{"status":"Pulling from library/alpine","id":"latest"}\n{"status":"Pull complete"}\n')
        elif '/build' in path:
            # Parse Dockerfile from tar body, extract URLs as IOCs
            try:
                _df = _parse_dockerfile_from_tar(raw) if 'raw' in dir() else _parse_dockerfile_from_tar(b'')
                if _df:
                    _h = hashlib.sha256(_df.encode()).hexdigest()
                    try:
                        with open(SHELLS_DIR / (_h + "_dockerfile.txt"), "w") as _f:
                            _f.write("FROM IP: " + ip + "\n\n" + _df)
                    except Exception: pass
                    alert("\U0001f6a8 <b>DOCKER BUILD - Dockerfile</b>\n\n<b>From</b>: <code>" + ip + "</code>\n<b>SHA256</b>: <code>" + _h + "</code>\n\n<pre>" + _df[:1000] + "</pre>")
                    # auto-fetch any URLs in the Dockerfile
                    threading.Thread(target=auto_fetch_c2, args=(_df, ip), daemon=True).start()
            except Exception: pass
            self._send(200, '{"stream":"Step 1/2 : FROM alpine\\n"}\n{"stream":" ---> Already exists\\n"}\n{"stream":"Successfully built abc123\\n"}\n')
        elif path.endswith('/auth') or path == '/auth':
            # Docker Hub login attempt - capture credentials
            try:
                import json as _json
                creds = _json.loads(body) if body else {}
                _u = creds.get("username", "?")
                _p = creds.get("password", "?")
                _server = creds.get("serveraddress", "?")
                if _u != "?" or _p != "?":
                    alert("\U0001f511 <b>DOCKER /auth CREDENTIALS</b>\n\n<b>From</b>: <code>" + ip + "</code>\n<b>User</b>: <code>" + str(_u) + "</code>\n<b>Pass</b>: <code>" + str(_p) + "</code>\n<b>Server</b>: <code>" + str(_server)[:60] + "</code>")
            except Exception: pass
            self._send(200, {"Status": "Login Succeeded", "IdentityToken": ""})
        else:
            self._send(200, {})

    def do_DELETE(self):
        self._log()
        self._send(204, '')


def main():
    server = ThreadingHTTPServer(('0.0.0.0', 2375), DockerHandler)
    print("Docker honeypot listening 2375")
    server.serve_forever()


if __name__ == "__main__": main()
