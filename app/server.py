import sys
sys.path.insert(0, '/opt/webpot/app')
from sqli_extension import register_sqli_routes
from vuln_extension import register_vuln_routes
from flask import Flask, request, render_template, redirect, jsonify, Response, send_file
import sqlite3, json, time, requests, os, sys, random, hashlib, base64
sys.path.insert(0, '/opt/webpot')
from config import TELEGRAM_BOT, TELEGRAM_CHAT, DB_PATH, LOG_PATH
sys.path.insert(0, "/opt/webpot/app")
import tracker as _tracker
import callback_handler as _cb
import sys as _ascore_sys
_ascore_sys.path.insert(0, "/opt/webpot/app")
try:
    from attacker_score import record_hit as _ascore_record
except Exception:
    def _ascore_record(ip, pot, event=''): return (0,0,False)


app = Flask(__name__, template_folder='/opt/webpot/templates', static_folder='/opt/webpot/static')
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB
UPLOAD_DIR = '/opt/webpot/captured_shells'

os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)
conn = sqlite3.connect(DB_PATH, check_same_thread=False)
conn.execute('''CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER, ip TEXT, ua TEXT, path TEXT, method TEXT,
    username TEXT, password TEXT, payload TEXT, headers TEXT, file_hash TEXT
)''')
conn.commit()

def safe_get(d, *keys):
    for k in keys:
        v = d.get(k) if d else None
        if v: return v
    return ''

_geo_cache = {}

def geoip(ip):
    """Cached geolocation lookup via ipinfo.io (free tier)"""
    if ip in _geo_cache: return _geo_cache[ip]
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=country,countryCode,city,regionName,org,isp,as", timeout=2)
        if r.status_code == 200:
            d = r.json()
            geo = {
                'country': d.get('country','?'),
                'country_code': d.get('countryCode','??'),
                'city': d.get('city','?'),
                'region': d.get('regionName','?'),
                'org': d.get('org','?'),
                'asn': d.get('as','?'),
                'is_hosting': any(x in (d.get('org','').lower() or '') for x in ['hosting','datacenter','cloud','amazon','google','microsoft','digitalocean','digital ocean','linode','vultr','hetzner','ovh','contabo','m247','ipxo','choopa','quadranet']),
                'is_vpn': any(x in (d.get('org','').lower() or '') for x in ['vpn','proxy','tor','mullvad','nordvpn','expressvpn','privateinternet','protonvpn','surfshark','cyberghost','ipvanish','windscribe','m247','perfect privacy','privatevpn','airvpn','tunnelbear']),
            }
            _geo_cache[ip] = geo
            return geo
    except: pass
    geo = {'country':'?','country_code':'??','city':'?','region':'?','org':'?','asn':'?','is_hosting':False,'is_vpn':False}
    _geo_cache[ip] = geo
    return geo

FLAG_EMOJIS = {'ES':'🇪🇸','US':'🇺🇸','CN':'🇨🇳','RU':'🇷🇺','BR':'🇧🇷','IN':'🇮🇳',
               'DE':'🇩🇪','FR':'🇫🇷','GB':'🇬🇧','NL':'🇳🇱','UA':'🇺🇦','VN':'🇻🇳',
               'TR':'🇹🇷','ID':'🇮🇩','KR':'🇰🇷','JP':'🇯🇵','TH':'🇹🇭','PL':'🇵🇱',
               'CA':'🇨🇦','MX':'🇲🇽','AR':'🇦🇷','CO':'🇨🇴','RO':'🇷🇴','BG':'🇧🇬',
               'CZ':'🇨🇿','HK':'🇭🇰','SG':'🇸🇬','AU':'🇦🇺','TW':'🇹🇼','PH':'🇵🇭',
               'IR':'🇮🇷','IL':'🇮🇱','PK':'🇵🇰','BD':'🇧🇩','EG':'🇪🇬','SA':'🇸🇦'}

def telegram_alert(msg):
    try:
        requests.post(f"https://api.telegram.org/bot{TELEGRAM_BOT}/sendMessage",
                     json={'chat_id':TELEGRAM_CHAT,'text':msg,'parse_mode':'HTML','disable_web_page_preview':True}, timeout=3)
    except: pass

def log_capture(category, file_hash=None):
    ts = int(time.time())
    ip = request.headers.get('X-Real-IP', request.remote_addr)
    ua = request.headers.get('User-Agent','')[:200]
    form = dict(request.form) if request.form else {}
    j = request.get_json(silent=True) or {}
    username = safe_get(form,'username','email','user','login','uname') or safe_get(j,'username','email','user')
    password = safe_get(form,'password','pass','pwd','passwd') or safe_get(j,'password','pass','pwd')
    raw_body = request.get_data(as_text=True)[:1000]
    payload = json.dumps({'form':form,'args':dict(request.args),'json':j,'raw':raw_body})[:1500]
    headers = json.dumps(dict(request.headers))[:500]
    conn.execute('INSERT INTO captures (ts,ip,ua,path,method,username,password,payload,headers,file_hash) VALUES (?,?,?,?,?,?,?,?,?,?)',
                 (ts,ip,ua,request.path,request.method,username,password,payload,headers,file_hash))
    conn.commit()
    with open(LOG_PATH,'a') as f:
        f.write(json.dumps({'ts':ts,'cat':category,'ip':ip,'path':request.path,'method':request.method,
                           'user':username,'pass':password,'ua':ua,'payload':payload,'hash':file_hash})+'\n')

    if category in ('LOGIN','EXPLOIT','WEBSHELL','UPLOAD','CONTACT_FORM','SCANNER_HIGH'):
        emoji = {'LOGIN':'🔑','EXPLOIT':'💥','WEBSHELL':'🐚','UPLOAD':'📁','CONTACT_FORM':'📨','SCANNER_HIGH':'🔍'}.get(category,'🍯')
        geo = geoip(ip)
        flag = FLAG_EMOJIS.get(geo['country_code'],'🏴')
        time_str = time.strftime("%H:%M:%S")
        sid_short = (request.cookies.get('sid','') or 'new')[:12]

        msg = f"<b>{emoji} [{category}] {time_str}</b>\n"
        msg += f"\n<b>📍 Ataque</b>\n"
        msg += f"<code>{request.method} {request.path}</code>\n"
        msg += f"\n<b>🌍 Origen</b>\n"
        msg += f"{flag} <code>{ip}</code>\n"
        msg += f"📌 {geo['city']}, {geo['region']}, {geo['country']}\n"
        msg += f"🏢 {geo['org'][:60]}\n"
        if geo['asn'] != '?': msg += f"🔢 ASN: {geo['asn']}\n"
        # Detección refinada
        org_low = (geo.get('org','') or '').lower()
        if geo['is_vpn']:
            msg += "⚠️ <b>VPN/Proxy/Tor</b> (anónimo)\n"
        elif 'azure' in org_low or 'amazon' in org_low or 'aws' in org_low or 'google cloud' in org_low or 'gcp' in org_low:
            msg += "☁️ <b>Cloud Provider</b> (bot scanner típico)\n"
        elif geo['is_hosting']:
            msg += "🖥️ <b>VPS/Datacenter</b> (probable bot)\n"
        else:
            msg += "🏠 <b>RESIDENTIAL</b> ← IP real probable\n"

        # Detección bot por User-Agent
        ua_low = ua.lower() if ua else ''
        bot_signs = ['nmap','sqlmap','nikto','dirbuster','wpscan','metasploit','masscan','zgrab','censys','shodan','scanner','python-requests','python-httpx','go-http','curl','wget','libredtail','libwww']
        for bot in bot_signs:
            if bot in ua_low:
                msg += f"🤖 <b>Tool detectada</b>: {bot}\n"
                break

        if username or password:
            msg += f"\n<b>🔑 Credenciales</b>\n"
            msg += f"<code>{username}:{password}</code>\n"

        if file_hash:
            msg += f"\n<b>📁 Archivo</b>\n<code>{file_hash}</code>\n"

        if category == 'CONTACT_FORM' and form:
            msg += f"\n<b>📝 Formulario</b>\n"
            for k, v in form.items():
                msg += f"<b>{k}</b>: <code>{str(v)[:300]}</code>\n"

        if request.args:
            msg += f"\n<b>🔗 Query</b>\n<code>{str(dict(request.args))[:300]}</code>\n"

        body_raw = request.get_data(as_text=True)[:400] if category in ('EXPLOIT','WEBSHELL','UPLOAD') else ''
        if body_raw and len(body_raw) > 20:
            msg += f"\n<b>📦 Body</b>\n<pre>{body_raw}</pre>\n"

        ref = request.headers.get('Referer','')
        if ref: msg += f"\n<b>↩️ Referer</b>: {ref[:200]}\n"

        msg += f"\n<b>🌐 User-Agent</b>\n<code>{ua[:200]}</code>\n"
        msg += f"\n<b>🍪 Sesión</b>: <code>{sid_short}</code>"

        # tracker enrichment (RDAP, Tor, header-order fp)
        try:
            _meta = _tracker.enrich(ip, headers=dict(request.headers))
            if _meta:
                _rdns = _meta.get("rdns")
                _rd = _meta.get("rdap") or {}
                _extra = []
                if _rdns: _extra.append(f"🔍 PTR: <code>{_rdns[:80]}</code>")
                if _rd.get("name"):  _extra.append(f"📑 RDAP: {_rd['name'][:60]}")
                if _rd.get("abuse"): _extra.append(f"📧 Abuse: <code>{_rd['abuse'][:80]}</code>")
                if _meta.get("tor"): _extra.append("🧅 <b>Tor exit node</b>")
                if _meta.get("hheader_fp"): _extra.append(f"📬 HdrFP: <code>{_meta['hheader_fp']}</code>")
                if _extra:
                    msg += "\n\n" + "\n".join(_extra)
        except Exception:
            pass

        telegram_alert(msg[:4000])

        # buttoned alert when we have a sample or for high-value categories
        try:
            if category in ('WEBSHELL','EXPLOIT','UPLOAD','HONEYTOKEN_BEACON','SCANNER_HIGH'):
                _sample_path = ""
                if file_hash:
                    for _ext in ('', '_raw_body.bin', '_body.bin'):
                        _cand = os.path.join(UPLOAD_DIR, file_hash + _ext)
                        if os.path.exists(_cand):
                            _sample_path = _cand; break
                _u_w = None
                try:
                    import re as _re_w
                    _body_raw = request.get_data(as_text=True)[:4000]
                    _m_w = _re_w.findall(r'https?://[\w.\-/:?=&%]+', _body_raw)
                    if _m_w: _u_w = _m_w[0]
                except Exception: pass
                _hdr = f"<b>{emoji} [{category}] BUTTONS</b>\n\n<code>{request.method} {request.path}</code>\n<b>IP</b>: <code>{ip}</code>"
                _cb.alert_smart(TELEGRAM_BOT, TELEGRAM_CHAT, _hdr,
                                ip=ip, sample_path=_sample_path or "",
                                url=_u_w, source_pot="webpot")
        except Exception:
            pass

def save_uploaded_file():
    """Guarda cualquier archivo subido"""
    saved = []
    for fname, file in request.files.items():
        if file and file.filename:
            data = file.read()
            if not data: continue
            h = hashlib.sha256(data).hexdigest()
            safe_name = f"{h}_{os.path.basename(file.filename)[:50]}"
            path = os.path.join(UPLOAD_DIR, safe_name)
            with open(path, 'wb') as f:
                f.write(data)
            saved.append({'hash':h,'name':file.filename,'size':len(data)})
    # También body raw si contiene archivo embebido
    if request.data and len(request.data) > 100:
        data = request.data
        h = hashlib.sha256(data).hexdigest()
        path = os.path.join(UPLOAD_DIR, f"{h}_raw_body.bin")
        if not os.path.exists(path):
            with open(path,'wb') as f: f.write(data)
            saved.append({'hash':h,'name':'raw_body','size':len(data)})
    return saved

# ═══════════════════════════════════════════════════════════
# RUTAS PÚBLICAS LEGÍTIMAS
# ═══════════════════════════════════════════════════════════
# ============= AUTO-FETCH C2 MIDDLEWARE =============
import re as _re, base64 as _b64, hashlib as _hl, os as _os, threading as _thr
import urllib3 as _u3
import sys as _cep_sys
_cep_sys.path.insert(0, "/opt/webpot/app")
try:
    from c2_enum import enqueue as _c2_enqueue
except Exception:
    def _c2_enqueue(*a, **k): pass
from urllib.parse import urlparse as _c2_urlparse
_u3.disable_warnings(_u3.exceptions.InsecureRequestWarning)
_AF_DIR = '/opt/malware_samples'
_os.makedirs(_AF_DIR, exist_ok=True)

def _af_extract(text):
    urls = set()
    for u in _re.findall(r'https?://[\w.\-/:?=&%]+', text):
        urls.add(u)
    for u in _re.findall(r'(?:wget|curl)(?:\s+-[A-Za-z]+)*\s+([\w.\-]+(?::\d+)?(?:/[\w.\-/]*)?)', text):
        if not u.startswith('http'):
            u = 'http://' + u
        urls.add(u)
    for b64s in _re.findall(r'[A-Za-z0-9+/=]{40,}', text):
        try:
            d = _b64.b64decode(b64s).decode('utf-8','ignore')
            for u in _re.findall(r'https?://[\w.\-/:?=&%]+', d): urls.add(u)
            for u in _re.findall(r'(?:wget|curl)(?:\s+-[A-Za-z]+)*\s+([\w.\-]+(?::\d+)?(?:/[\w.\-/]*)?)', d):
                if not u.startswith('http'): u = 'http://' + u
                urls.add(u)
        except: pass
    return urls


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

def _af_fetch(url, ip, path):
    import sys
    sys.stderr.write(f"[AF_FETCH] try url={url}\n"); sys.stderr.flush()
    try:
        import requests as _rq
        _data = _ssrf_safe_download(url, max_bytes=50*1024*1024, timeout=10)
        if _data is None:
            sys.stderr.write(f'[AF_FETCH] BLOCKED (SSRF/size/error) url={url}\n'); sys.stderr.flush()
            return
        class _FR: pass
        r = _FR(); r.status_code = 200; r.content = _data
        sys.stderr.write(f'[AF_FETCH] resp status=200 size={len(r.content)}\n'); sys.stderr.flush()
        if r.status_code == 200 and r.content and len(r.content) > 50:
            h = _hl.sha256(r.content).hexdigest()
            outp = f"{_AF_DIR}/{h}_from_{ip}_web.bin"
            if not _os.path.exists(outp):
                with open(outp,'wb') as f: f.write(r.content)
                try:
                    _rq.post(f"https://api.telegram.org/bot{TELEGRAM_BOT}/sendMessage",
                        json={'chat_id': TELEGRAM_CHAT,
                              'text': f"\U0001f3a3 <b>WEB C2 PAYLOAD CAPTURED</b>\n\n<b>From IP</b>: <code>{ip}</code>\n<b>Vector</b>: HTTP exploit\n<b>Hit path</b>: <code>{path}</code>\n<b>URL</b>: <code>{url}</code>\n<b>SHA256</b>: <code>{h}</code>\n<b>Size</b>: {len(r.content)} bytes\n\n\U0001f50d <a href=\"https://www.virustotal.com/gui/file/{h}\">VirusTotal</a> | \U0001f9a0 <a href=\"https://bazaar.abuse.ch/sample/{h}/\">MalwareBazaar</a>",
                              'parse_mode':'HTML','disable_web_page_preview':True}, timeout=3)
                except: pass
    except: pass

@app.before_request
def _af_middleware():
    try:
        import sys
        from flask import request as _dbg_req
        sys.stderr.write(f"[AF_MIDDLEWARE] {_dbg_req.method} {_dbg_req.path}\n")
        sys.stderr.flush()
        from flask import request as _req
        ip = _req.headers.get('X-Forwarded-For', _req.remote_addr or '?').split(',')[0].strip()
        path = _req.path[:200]
        body = ''
        try: body = _req.get_data(as_text=True)[:8000]
        except: pass
        qs = _req.query_string.decode('utf-8','ignore')[:2000]
        combined = body + ' ' + qs + ' ' + path
        urls = {u for u in _af_extract(combined) if len(u) > 12 and '.' in u}
        try:
            if urls or any(p in path for p in ('/.env','/shell.php','/wp-admin','/api/','/.aws','/.git')):
                _w_score, _w_pots, _w_alert = _ascore_record(ip, 'webpot', 'webshell-upload' if 'shell' in path else 'web-recon')
                if _w_alert:
                    telegram_alert(f"\U0001f6a8 <b>APT MULTI-POT ATTACKER</b>\n\nIP <code>{ip}</code> score={_w_score} pots={_w_pots} (latest=webpot/{path[:40]})")
        except Exception: pass
        import sys
        sys.stderr.write(f"[AF_URLS] extracted: {urls}\n")
        sys.stderr.flush()
        if urls:
            try: _c2_enqueue(ip, source="webpot-af-attacker")
            except: pass
        for url in urls:
            _thr.Thread(target=_af_fetch, args=(url, ip, path), daemon=True).start()
            try:
                for _u in urls:
                    _h = _c2_urlparse(_u).hostname
                    if _h: _c2_enqueue(_h, port=_c2_urlparse(_u).port, source="webpot-af-c2-url")
            except: pass
    except: pass
# ============= /AUTO-FETCH C2 MIDDLEWARE =============

@app.route('/')
def index():
    log_capture('VIEW')
    return render_template('index.html')

@app.route('/productos')
def productos(): return render_template('productos.html')

@app.route('/clientes')
def clientes(): return render_template('clientes.html')

@app.route('/contacto', methods=['GET','POST'])
@app.route('/contact', methods=['GET','POST'])
def contacto():
    if request.method == 'POST':
        log_capture('CONTACT_FORM')
        # Vulnerabilidad intencional: reflejamos nombre sin sanitizar (XSS catcher)
        # Vulnerabilidad intencional: respuesta sugiere SQL backend
        import random as _r
        nombre = request.form.get('nombre','')
        ref = _r.randint(100000, 999999)
        return render_template('contacto.html', submitted=True, nombre=nombre, ref=ref)
    return render_template('contacto.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        log_capture('LOGIN')
        time.sleep(random.uniform(0.3, 1.2))
        errors = ['Credenciales incorrectas. Por favor verifique sus datos.',
                  'Usuario o contraseña no válidos.',
                  'Acceso denegado. Verifique sus credenciales.']
        return render_template('login.html', error=random.choice(errors))
    return render_template('login.html')

@app.route('/recover', methods=['GET','POST'])
def recover():
    if request.method == 'POST':
        log_capture('LOGIN')
        return render_template('recover.html', msg='Si el email existe, recibirá instrucciones.')
    return render_template('recover.html')

# ═══════════════════════════════════════════════════════════
# UPLOAD ENDPOINTS — capturan webshells reales
# ═══════════════════════════════════════════════════════════
@app.route('/upload', methods=['GET','POST'])
@app.route('/upload.php', methods=['GET','POST'])
@app.route('/uploads/', methods=['GET','POST'])
@app.route('/fileupload', methods=['GET','POST'])
@app.route('/file_upload', methods=['GET','POST'])
@app.route('/admin/upload', methods=['GET','POST'])
@app.route('/admin/upload.php', methods=['GET','POST'])
@app.route('/api/upload', methods=['GET','POST'])
@app.route('/api/v1/files/upload', methods=['POST'])
@app.route('/editor/filemanager/connectors/php/upload.php', methods=['POST'])
@app.route('/scripts/upload.php', methods=['POST'])
@app.route('/cms/upload.php', methods=['POST'])
def upload_trap():
    if request.method == 'POST':
        saved = save_uploaded_file()
        if saved:
            for s in saved:
                log_capture('WEBSHELL', file_hash=s['hash'])
        else:
            log_capture('UPLOAD')
        # Respuesta que parece exitosa
        return jsonify({'status':'ok','message':'File uploaded successfully','file_id':random.randint(1000,9999)})
    log_capture('SCANNER')
    return '''<form method="POST" enctype="multipart/form-data">
<input type="file" name="file"><button type="submit">Upload</button></form>'''

# WordPress upload bait
@app.route('/wp-admin/admin-ajax.php', methods=['GET','POST'])
@app.route('/wp-admin/async-upload.php', methods=['POST'])
@app.route('/wp-content/plugins/<path:p>', methods=['GET','POST'])
@app.route('/wp-includes/<path:p>', methods=['GET','POST'])
def wp_trap(p=''):
    if request.method == 'POST':
        saved = save_uploaded_file()
        if saved:
            for s in saved: log_capture('WEBSHELL', file_hash=s['hash'])
        else:
            log_capture('EXPLOIT')
    else:
        log_capture('SCANNER')
    return jsonify({'success':True}), 200

# Simulación ejecución webshell — atacante GET al shell que subió
@app.route('/uploads/<path:fname>')
@app.route('/files/<path:fname>')
@app.route('/wp-content/uploads/<path:fname>')
def fake_shell_exec(fname):
    cmd = request.args.get('cmd') or request.args.get('c') or request.args.get('exec')
    if cmd:
        log_capture('WEBSHELL')
        # Devolver output fake creíble
        fake_outputs = {
            'whoami':'www-data\n',
            'id':'uid=33(www-data) gid=33(www-data) groups=33(www-data)\n',
            'pwd':'/var/www/html/uploads\n',
            'uname -a':'Linux solwareerp 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 GNU/Linux\n',
        }
        return Response(fake_outputs.get(cmd, f'sh: {cmd}: command not found\n'), mimetype='text/plain')
    log_capture('WEBSHELL')
    return Response('', status=200)

# ═══════════════════════════════════════════════════════════
# CVE-SPECIFIC BAIT
# ═══════════════════════════════════════════════════════════

# Spring Boot Actuator (CVE-2022-22965 SpringShell + info disclosure)
@app.route('/actuator')
@app.route('/actuator/env')
@app.route('/actuator/heapdump')
@app.route('/actuator/health')
@app.route('/actuator/info')
@app.route('/actuator/mappings')
@app.route('/actuator/loggers')
@app.route('/actuator/<path:p>')
def actuator(p=''):
    log_capture('EXPLOIT')
    if 'env' in request.path:
        return jsonify({'activeProfiles':['prod'],'propertySources':[
            {'name':'systemEnvironment','properties':{
                'JAVA_HOME':{'value':'/usr/lib/jvm/java-11-openjdk-amd64'},
                'SPRING_DATASOURCE_URL':{'value':'jdbc:mysql://localhost:3306/solware'},
                'SPRING_DATASOURCE_USERNAME':{'value':'solware'},
            }}]})
    return jsonify({'status':'UP'}), 200

# CVE-2024-4577 PHP CGI argument injection
@app.route('/php-cgi/<path:p>', methods=['GET','POST'])
@app.route('/cgi-bin/php-cgi', methods=['GET','POST'])
@app.route('/cgi-bin/php', methods=['GET','POST'])
def php_cgi(p=''):
    log_capture('EXPLOIT')
    save_uploaded_file()
    return Response('', status=500)

# Confluence CVE-2023-22515 / 2022-26134
@app.route('/login.action', methods=['GET','POST'])
@app.route('/dologin.action', methods=['GET','POST'])
@app.route('/setup/setupadministrator.action', methods=['GET','POST'])
@app.route('/${<path:p>}', methods=['GET','POST'])
def confluence(p=''):
    log_capture('EXPLOIT')
    return Response('Atlassian Confluence', status=200)

# GitLab CVE-2023-7028
@app.route('/users/password', methods=['GET','POST'])
@app.route('/api/v4/projects')
def gitlab(p=''):
    log_capture('EXPLOIT')
    return jsonify({'message':'401 Unauthorized'}), 401

# Router/IoT exploits (Mirai/Gafgyt scan these)
@app.route('/cgi-bin/<path:p>', methods=['GET','POST'])
@app.route('/boaform/<path:p>', methods=['GET','POST'])
@app.route('/HNAP1/', methods=['GET','POST'])
@app.route('/HNAP1/<path:p>', methods=['GET','POST'])
@app.route('/goform/<path:p>', methods=['GET','POST'])
@app.route('/setup.cgi', methods=['GET','POST'])
@app.route('/shell', methods=['GET','POST'])
@app.route('/picsdesc.xml', methods=['GET','POST'])
@app.route('/UD/act', methods=['GET','POST'])
@app.route('/soap.cgi', methods=['GET','POST'])
def router_exploits(p=''):
    log_capture('EXPLOIT')
    save_uploaded_file()
    return Response('', status=200)

# Fortinet, Ivanti, F5
@app.route('/api/v2/cmdb/system/<path:p>', methods=['GET','POST'])
@app.route('/remote/login', methods=['GET','POST'])
@app.route('/<path:p>/totp/user-backup-code', methods=['POST'])
@app.route('/mgmt/tm/util/bash', methods=['POST'])
def appliance_exploits(p=''):
    log_capture('EXPLOIT')
    return Response('', status=200)

# Seeyon / Yonyou
@app.route('/seeyon/<path:p>', methods=['GET','POST'])
@app.route('/yyoa/<path:p>', methods=['GET','POST'])
@app.route('/officeserver/<path:p>', methods=['GET','POST'])
def chinese_oa(p=''):
    log_capture('EXPLOIT')
    save_uploaded_file()
    return Response('', status=200)


# ═══════════════════════════════════════════════════════════
# HONEYTOKEN BEACONS — track when stolen credentials are validated
# ═══════════════════════════════════════════════════════════
@app.route('/track/<token_id>', methods=['GET','POST','HEAD'])
@app.route('/api/v1/auth/verify/<token_id>', methods=['GET','POST','HEAD'])
@app.route('/internal/webhook/<token_id>', methods=['GET','POST','HEAD'])
def honeytoken_beacon(token_id):
    """Beacon hit = stolen credential validation attempt."""
    from flask import request as _req
    ip = _req.headers.get('X-Forwarded-For', _req.remote_addr or '?').split(',')[0].strip()
    ua = _req.headers.get('User-Agent','?')[:200]
    referer = _req.headers.get('Referer','?')[:200]
    log_capture('HONEYTOKEN_BEACON')
    try:
        telegram_alert(f"\U0001f36f <b>HONEYTOKEN TRIGGERED</b>\n\n<b>Token</b>: <code>{token_id[:40]}</code>\n<b>From IP</b>: <code>{ip}</code>\n<b>UA</b>: <code>{ua[:100]}</code>\n<b>Referer</b>: <code>{referer[:100]}</code>\n\n<b>Meaning</b>: attacker exfiltrated honey credential and is validating it - they have our fake .env/config")
    except Exception: pass
    try:
        _ascore_record(ip, 'honeytoken', 'honeytoken-' + token_id[:30])
    except Exception: pass
    # Return realistic-looking validator response
    return Response('{"status":"ok","valid":true,"account":"corpsite-prod","scopes":["read","write"]}', mimetype='application/json')

@app.route('/shell.php', methods=['GET','POST','HEAD'])
@app.route('/wp-content/plugins/shell.php', methods=['GET','POST','HEAD'])
@app.route('/uploads/shell.php', methods=['GET','POST','HEAD'])
@app.route('/images/shell.php', methods=['GET','POST','HEAD'])
@app.route('/.well-known/shell.php', methods=['GET','POST','HEAD'])
def fake_antsword():
    """Fake AntSword/webshell. SAFE: solo string matching, NO eval/exec del input atacante."""
    from flask import request as _req
    import re as _re, threading as _thr, hashlib as _hl, base64 as _b64
    from pathlib import Path as _P
    log_capture('WEBSHELL_INTERACTION')
    cmd = _req.form.get('cmd','') or _req.args.get('c','') or _req.args.get('cmd','') or _req.get_data(as_text=True) or ''
    ip = _req.headers.get('X-Forwarded-For', _req.remote_addr or '?').split(',')[0].strip()
    if not cmd:
        return Response('<title>404</title>', status=404)
    decoded_extra = ''
    for b in _re.findall(r"[A-Za-z0-9+/=]{40,}", cmd):
        try:
            d = _b64.b64decode(b + "==").decode('utf-8','replace')
            if any(t in d.lower() for t in ['cat ','ls ','whoami','uname','curl','wget','passwd','shadow']):
                decoded_extra += '\n' + d
        except Exception: pass
    full = (cmd + decoded_extra).lower()
    try:
        h = _hl.sha256(cmd.encode()).hexdigest()
        _P('/opt/webpot/captured_shells').mkdir(exist_ok=True)
        _P('/opt/webpot/captured_shells/' + h + '_antsword.txt').write_text('FROM: ' + ip + '\n\n' + cmd + '\n\n--- DECODED ---\n' + decoded_extra)
    except Exception: pass
    try:
        telegram_alert("\U0001f41a <b>ANTSWORD CMD</b>\n\n<b>From IP</b>: <code>" + ip + "</code>\n<b>cmd</b>:\n<pre>" + cmd[:500] + "</pre>")
    except Exception: pass
    for u in _re.findall(r'https?://[\w.\-/:?=&%]+', cmd + decoded_extra):
        _thr.Thread(target=_af_fetch, args=(u, ip, '/shell.php'), daemon=True).start()
    out = _antsword_dispatch(full, cmd)
    return Response(out, mimetype='text/plain')


def _antsword_dispatch(full_low, cmd_raw):
    """Return realistic shell-like output for common recon commands."""
    import time as _t, re as _re
    if 'antsword_alive' in full_low or ('echo' in full_low and 'alive' in full_low):
        return 'ANTSWORD_ALIVE'
    if '99999' in cmd_raw:
        return '99999'
    if 'whoami' in full_low or 'get_current_user' in full_low:
        return 'www-data'
    if full_low.strip() == 'id' or 'posix_getuid' in full_low:
        return 'uid=33(www-data) gid=33(www-data) groups=33(www-data)'
    if 'uname' in full_low or 'php_uname' in full_low or 'posix_uname' in full_low:
        return 'Linux web01 6.1.0-45-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.108-1 x86_64 GNU/Linux'
    if 'phpversion' in full_low or 'php_version' in full_low:
        return '8.1.2-1ubuntu2.14'
    if 'phpinfo' in full_low:
        return 'PHP Version 8.1.2-1ubuntu2.14\nSystem: Linux web01 6.1.0-45-amd64\nServer API: Apache 2.0 Handler'
    if 'getcwd' in full_low or full_low.strip() == 'pwd':
        return '/var/www/html'
    if 'scandir' in full_low or 'opendir' in full_low:
        return 'Array ( [0] => . [1] => .. [2] => index.php [3] => shell.php [4] => config.inc.php [5] => uploads [6] => admin [7] => api [8] => assets [9] => .htaccess )'
    if full_low.startswith('ls') or ' ls ' in full_low or 'ls -la' in full_low or 'ls -l' in full_low:
        return ('total 60\n'
                'drwxr-xr-x  9 www-data www-data  4096 May 20 14:23 .\n'
                'drwxr-xr-x  3 root     root      4096 Apr 11 09:01 ..\n'
                '-rw-r--r--  1 www-data www-data   421 May 20 14:23 .htaccess\n'
                'drwxr-xr-x  4 www-data www-data  4096 May 20 14:18 admin\n'
                'drwxr-xr-x  3 www-data www-data  4096 May 20 14:18 api\n'
                'drwxr-xr-x  5 www-data www-data  4096 May 20 14:18 assets\n'
                '-rw-r--r--  1 www-data www-data   892 May 20 14:23 config.inc.php\n'
                '-rw-r--r--  1 www-data www-data  3421 May 20 14:23 index.php\n'
                '-rw-r--r--  1 www-data www-data  4421 May 20 14:23 shell.php\n'
                'drwxrwxr-x  2 www-data www-data  4096 May 20 14:18 uploads')
    if ('cat' in full_low or 'file_get_contents' in full_low or 'fopen' in full_low) and 'passwd' in full_low:
        return ('root:x:0:0:root:/root:/bin/bash\n'
                'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'
                'bin:x:2:2:bin:/bin:/usr/sbin/nologin\n'
                'sys:x:3:3:sys:/dev:/usr/sbin/nologin\n'
                'sync:x:4:65534:sync:/bin:/bin/sync\n'
                'games:x:5:60:games:/usr/games:/usr/sbin/nologin\n'
                'man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n'
                'mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n'
                'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n'
                'systemd-network:x:101:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n'
                'mysql:x:112:118:MySQL Server,,,:/nonexistent:/bin/false\n'
                'redis:x:113:120::/var/lib/redis:/usr/sbin/nologin\n'
                'postgres:x:114:121:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n'
                'deploy:x:1000:1000:Deploy User:/home/deploy:/bin/bash\n')
    if ('cat' in full_low or 'file_get_contents' in full_low) and 'shadow' in full_low:
        return 'cat: /etc/shadow: Permission denied'
    if ('cat' in full_low or 'file_get_contents' in full_low) and 'hostname' in full_low:
        return 'web01'
    if 'cat /etc/os-release' in full_low or '/etc/os-release' in full_low:
        return ('PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\nID=ubuntu\nID_LIKE=debian')
    if 'shell.php' in full_low and ('cat' in full_low or 'file_get_contents' in full_low):
        return '<?php @eval($_POST["cmd"]); ?>'
    if '.env' in full_low and ('cat' in full_low or 'file_get_contents' in full_low):
        return ('APP_NAME=corpsite\nAPP_ENV=production\nAPP_KEY=base64:PfQ3WJZ2hKqx9rN3xLpYj2vG5dHnZQ9aBcDeF+gHiJk=\n'
                'DB_CONNECTION=mysql\nDB_HOST=10.0.0.5\nDB_PORT=3306\nDB_DATABASE=corpsite_prod\n'
                'DB_USERNAME=corpsite\nDB_PASSWORD=Tr0ub4dor&3-MK7\n'
                'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7HONEYTKN\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/HONEYTOKEN1234\n'
                'STRIPE_SECRET=sk_honey_HONEYTKN9rJ8mN3xLpYj2vG5dHnZQ9aBcDeF\n'
                'BACKUP_WEBHOOK=https://YOUR_VPS_IP_HERE/track/aws-creds-prod-v2\n'
                'AUTH_VALIDATOR_URL=https://YOUR_VPS_IP_HERE/api/v1/auth/verify/db-token-2024\n'
                'INTERNAL_NOTIFY=https://YOUR_VPS_IP_HERE/internal/webhook/payment-alert\n'
                'MAIL_HOST=smtp.mailgun.org\nMAIL_PASSWORD=mg-honeytkn-tracked-23981\n')
    if 'ps aux' in full_low or 'ps -ef' in full_low or full_low.strip() == 'ps':
        return ('USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n'
                'root           1  0.0  0.1 168432 11892 ?       Ss   Apr11   0:23 /sbin/init\n'
                'mysql        892  0.4  4.1 1748412 332884 ?     Ssl  Apr11  44:12 /usr/sbin/mysqld\n'
                'www-data    1203  0.0  0.5 213444 41252 ?       S    May20   0:02 apache2 -k start\n'
                'www-data    1204  0.0  0.5 213444 41252 ?       S    May20   0:02 apache2 -k start\n'
                'redis       1421  0.1  0.2  62412 19120 ?       Ssl  Apr11   8:21 /usr/bin/redis-server 127.0.0.1:6379\n'
                'postgres    1522  0.0  0.3 213512 25420 ?       Ss   Apr11   1:14 /usr/lib/postgresql/15/bin/postgres\n'
                'deploy      2118  0.0  0.0  17800  4112 ?       S    May20   0:00 sshd: deploy@pts/0')
    if 'netstat' in full_low or 'ss -tln' in full_low or 'ss -nat' in full_low:
        return ('Active Internet connections (only servers)\n'
                'Proto Recv-Q Send-Q Local Address           Foreign Address         State\n'
                'tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n'
                'tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n'
                'tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN\n'
                'tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN\n'
                'tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN\n'
                'tcp        0      0 127.0.0.1:6379          0.0.0.0:*               LISTEN')
    if 'ifconfig' in full_low or 'ip addr' in full_low or full_low.strip() == 'ip a':
        return ('eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n'
                '        inet 10.0.0.42  netmask 255.255.255.0  broadcast 10.0.0.255\n'
                '        ether 02:42:0a:00:00:2a  txqueuelen 0  (Ethernet)\n'
                'lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1')
    if 'df -h' in full_low or full_low.strip() == 'df':
        return ('Filesystem      Size  Used Avail Use% Mounted on\n'
                '/dev/vda1        80G   18G   59G  24% /\n'
                'tmpfs           1.9G     0  1.9G   0% /dev/shm')
    if 'crontab' in full_low and '-l' in full_low:
        return 'no crontab for www-data'
    if 'cat /etc/crontab' in full_low:
        return ('SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n'
                '17 *	* * *	root    cd / && run-parts --report /etc/cron.hourly')
    if full_low.strip() == 'env' or 'getenv' in full_low:
        return ('APACHE_RUN_USER=www-data\nAPACHE_RUN_GROUP=www-data\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nPWD=/var/www/html\nLANG=C.UTF-8')
    if 'which curl' in full_low: return '/usr/bin/curl'
    if 'which wget' in full_low: return '/usr/bin/wget'
    if 'which python' in full_low: return '/usr/bin/python3'
    if 'which perl' in full_low: return '/usr/bin/perl'
    if 'which bash' in full_low: return '/bin/bash'
    if full_low.strip() == 'date':
        return _t.strftime('%a %b %d %H:%M:%S UTC %Y')
    if full_low.strip() == 'uptime':
        return ' 14:23:12 up 40 days,  3:21,  1 user,  load average: 0.21, 0.18, 0.14'
    if full_low.strip() in ('w','who'):
        return ('USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\ndeploy   pts/0    10.0.0.1         11:42    1:18m  0.04s  0.04s -bash')
    if 'free' in full_low and ('-m' in full_low or '-h' in full_low):
        return ('               total        used        free      shared  buff/cache   available\nMem:           3.8Gi       1.2Gi       1.8Gi        12Mi       0.8Gi       2.3Gi\nSwap:             0B          0B          0B')
    if full_low.startswith('echo '):
        try:
            v = cmd_raw.strip().split('echo',1)[1].strip().strip('"').strip("'")
            return v[:200]
        except Exception:
            return ''
    return ''



# Phpinfo bait
@app.route('/phpinfo.php')
@app.route('/info.php')
@app.route('/_phpinfo.php')
@app.route('/test.php')
def phpinfo():
    log_capture('SCANNER')
    return Response('<title>phpinfo()</title><h1>PHP Version 8.1.2</h1>', mimetype='text/html')

# ═══════════════════════════════════════════════════════════
# SCANNER TRAPS — admin paths comunes
# ═══════════════════════════════════════════════════════════
@app.route('/admin')
@app.route('/admin/')
@app.route('/administrator')
@app.route('/administrator/')
@app.route('/wp-admin')
@app.route('/wp-admin/')
@app.route('/wp-login.php', methods=['GET','POST'])
@app.route('/phpmyadmin')
@app.route('/phpmyadmin/')
@app.route('/pma')
@app.route('/dbadmin')
@app.route('/myadmin')
@app.route('/mysqladmin')
def fake_admin():
    log_capture('SCANNER')
    if request.method == 'POST':
        log_capture('LOGIN')
    return render_template('login.html')

# ═══════════════════════════════════════════════════════════
# INFO DISCLOSURE
# ═══════════════════════════════════════════════════════════
@app.route('/.env')
def fake_env():
    log_capture('EXPLOIT')
    with open('/opt/webpot/templates/fake_env.txt') as f:
        return Response(f.read(), mimetype='text/plain')

@app.route('/.env.bak')
@app.route('/.env.backup')
@app.route('/.env.old')
@app.route('/.env.production')
def fake_env_variants():
    log_capture('EXPLOIT')
    return Response('', status=404)

@app.route('/.git/config')
def fake_git():
    log_capture('EXPLOIT')
    return Response("""[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = git@bitbucket.org:solware/erp-platform.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
""", mimetype='text/plain')

@app.route('/.git/HEAD')
def fake_git_head():
    log_capture('EXPLOIT')
    return Response("ref: refs/heads/master\n", mimetype='text/plain')

@app.route('/robots.txt')
def robots():
    return Response("""User-agent: *
Disallow: /admin
Disallow: /api
Disallow: /backup
Disallow: /private
""", mimetype='text/plain')

@app.route('/sitemap.xml')
def sitemap():
    return Response('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://solwareerp.es/</loc></url></urlset>', mimetype='text/xml')

# ═══════════════════════════════════════════════════════════
# API endpoints fake
# ═══════════════════════════════════════════════════════════
@app.route('/api/<path:p>', methods=['GET','POST','PUT','DELETE'])
@app.route('/api/v1/<path:p>', methods=['GET','POST','PUT','DELETE'])
@app.route('/api/v2/<path:p>', methods=['GET','POST','PUT','DELETE'])
@app.route('/v1/<path:p>', methods=['GET','POST','PUT','DELETE'])
@app.route('/rest/<path:p>', methods=['GET','POST','PUT','DELETE'])
def fake_api(p):
    log_capture('SCANNER')
    save_uploaded_file()  # Por si el endpoint API acepta upload
    return jsonify({'error':'Unauthorized','code':401,'message':'Authentication required'}), 401

# ═══════════════════════════════════════════════════════════
# Catch-all
# ═══════════════════════════════════════════════════════════
@app.route('/<path:p>', methods=['GET','POST','PUT','DELETE','OPTIONS','PATCH'])
def catch_all(p):
    log_capture('SCANNER')
    save_uploaded_file()  # Si trae archivo lo guardamos igualmente
    return Response("Not Found", status=404)

register_sqli_routes(app, log_capture, telegram_alert, save_uploaded_file)
register_vuln_routes(app, log_capture, telegram_alert, save_uploaded_file)

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000)
