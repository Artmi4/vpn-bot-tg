from http.server import BaseHTTPRequestHandler
import json, os, socket, struct, subprocess, time, urllib.parse, base64, zipfile, threading, queue
import concurrent.futures
import requests

REPO = "Artmi4/vpn-bot-tg"
FILE_PATH = "best_configs.json"
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")

SOURCE_REPO = "igareck/vpn-configs-for-russia"
FALLBACK_URLS = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
]

XRAY_URL = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"
XRAY_PATH = "/tmp/xray_bin"
_xray_lock = threading.Lock()

def ensure_xray():
    with _xray_lock:
        if os.path.exists(XRAY_PATH) and os.access(XRAY_PATH, os.X_OK):
            return True
        try:
            r = requests.get(XRAY_URL, timeout=30, allow_redirects=True)
            if r.status_code != 200:
                return False
            zip_path = "/tmp/xray.zip"
            with open(zip_path, "wb") as f:
                f.write(r.content)
            with zipfile.ZipFile(zip_path, "r") as z:
                for name in z.namelist():
                    if name == "xray" or name.endswith("/xray"):
                        with open(XRAY_PATH, "wb") as f:
                            f.write(z.read(name))
                        break
            os.chmod(XRAY_PATH, 0o755)
            return os.path.exists(XRAY_PATH)
        except Exception as e:
            print("Xray download error:", e)
            return False

def get_source_urls():
    urls = []
    try:
        r = requests.get(f"https://api.github.com/repos/{SOURCE_REPO}/contents", timeout=15)
        if r.status_code == 200:
            for item in r.json():
                if item.get("name", "").endswith(".txt") and item.get("download_url"):
                    urls.append(item["download_url"])
    except Exception as e:
        print("Ошибка листинга:", e)
    return urls or FALLBACK_URLS

def maybe_b64_decode(text):
    stripped = "".join(text.split())
    if len(stripped) > 20 and "." not in stripped[:30]:
        try:
            decoded = base64.b64decode(stripped + "===").decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return text

def download_configs():
    uris = []
    urls = get_source_urls()
    for url in urls:
        try:
            r = requests.get(url, timeout=15)
            if r.status_code == 200:
                text = maybe_b64_decode(r.text)
                for line in text.splitlines():
                    line = line.strip()
                    if line.startswith(("vless://", "vmess://", "trojan://", "ss://")):
                        uris.append(line)
        except Exception as e:
            print("Ошибка скачивания", url, e)
    return list(dict.fromkeys(uris)), len(urls)

def get_prev_data():
    try:
        r = requests.get(
            f"https://raw.githubusercontent.com/{REPO}/main/{FILE_PATH}",
            timeout=10
        )
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}

def parse_vmess(uri):
    try:
        raw = uri[len("vmess://"):].strip()
        name = ""
        if "#" in raw:
            raw, frag = raw.split("#", 1)
            name = urllib.parse.unquote(frag)
        raw = raw.split("?")[0]
        pad = "=" * (-len(raw) % 4)
        data = json.loads(base64.b64decode(raw + pad).decode("utf-8", errors="ignore"))
        add = str(data.get("add", "")).strip()
        port = int(data.get("port", 443))
        uid = str(data.get("id", ""))
        aid = int(data.get("aid", 0) or 0)
        scy = str(data.get("scy", "auto") or "auto")
        net = str(data.get("net", "tcp") or "tcp")
        host = str(data.get("host", "") or "")
        path = str(data.get("path", "") or "")
        tls = str(data.get("tls", "") or "")
        sni = str(data.get("sni", "") or "")
        ps = str(data.get("ps", "") or name or add)
        if not add or not uid:
            return None
        stream = {
            "network": net if net in ("tcp", "ws", "grpc", "http", "h2", "kcp", "quic") else "tcp",
            "security": "tls" if tls == "tls" else "none"
        }
        if stream["security"] == "tls":
            stream["tlsSettings"] = {"serverName": sni or host or add, "allowInsecure": True}
        if stream["network"] == "ws":
            stream["wsSettings"] = {"path": path or "/", "headers": {"Host": host or sni or add}}
        elif stream["network"] == "grpc":
            stream["grpcSettings"] = {"serviceName": path or ""}
        outbound = {
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": add,
                    "port": port,
                    "users": [{"id": uid, "alterId": aid, "security": scy}]
                }]
            },
            "streamSettings": stream
        }
        return outbound, add, port, ps[:45]
    except Exception:
        return None

def parse_vless(uri):
    try:
        u = urllib.parse.urlparse(uri)
        uid = urllib.parse.unquote(u.username or "")
        host = u.hostname
        port = int(u.port or 443)
        q = urllib.parse.parse_qs(u.query)
        g = lambda k, d="": q.get(k, [d])[0]
        net = g("type", "tcp")
        security = g("security", "none")
        sni = g("sni") or g("host") or host
        hhost = g("host") or sni
        path = urllib.parse.unquote(g("path", "/"))
        flow = g("flow", "")
        fp = g("fp", "chrome")
        pbk = g("pbk", "")
        sid = g("sid", "")
        spx = g("spx", "/")
        name = urllib.parse.unquote(u.fragment) or f"{host}:{port}"
        if not host or not uid:
            return None
        stream = {"network": net, "security": security}
        if security == "tls":
            stream["tlsSettings"] = {"serverName": sni, "allowInsecure": True, "fingerprint": fp}
        elif security == "reality":
            stream["realitySettings"] = {
                "serverName": sni, "fingerprint": fp,
                "publicKey": pbk, "shortId": sid, "spiderX": spx
            }
        if net == "ws":
            stream["wsSettings"] = {"path": path or "/", "headers": {"Host": hhost}}
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": path if path != "/" else g("serviceName", "")}
        elif net in ("xhttp", "splithttp"):
            stream["network"] = "xhttp"
            stream["xhttpSettings"] = {"path": path or "/", "host": hhost}
        user = {"id": uid, "encryption": "none"}
        if flow:
            user["flow"] = flow
        outbound = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
            "streamSettings": stream
        }
        return outbound, host, port, name[:45]
    except Exception:
        return None

def parse_trojan(uri):
    try:
        u = urllib.parse.urlparse(uri)
        pwd = urllib.parse.unquote(u.username or "")
        host = u.hostname
        port = int(u.port or 443)
        q = urllib.parse.parse_qs(u.query)
        g = lambda k, d="": q.get(k, [d])[0]
        net = g("type", "tcp")
        sni = g("sni") or g("peer") or host
        hhost = g("host") or sni
        path = urllib.parse.unquote(g("path", "/"))
        name = urllib.parse.unquote(u.fragment) or f"{host}:{port}"
        if not host or not pwd:
            return None
        stream = {
            "network": net,
            "security": "tls",
            "tlsSettings": {"serverName": sni, "allowInsecure": True}
        }
        if net == "ws":
            stream["wsSettings"] = {"path": path or "/", "headers": {"Host": hhost}}
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": path if path != "/" else g("serviceName", "")}
        outbound = {
            "protocol": "trojan",
            "settings": {"servers": [{"address": host, "port": port, "password": pwd}]},
            "streamSettings": stream
        }
        return outbound, host, port, name[:45]
    except Exception:
        return None

def parse_ss(uri):
    try:
        raw = uri[len("ss://"):]
        name = ""
        if "#" in raw:
            raw, frag = raw.split("#", 1)
            name = urllib.parse.unquote(frag)
        raw = raw.split("?")[0]
        if "@" in raw:
            userinfo, hostport = raw.rsplit("@", 1)
            userinfo = urllib.parse.unquote(userinfo)
            pad = "=" * (-len(userinfo) % 4)
            dec = base64.b64decode(userinfo + pad).decode("utf-8", errors="ignore")
            method, pwd = dec.split(":", 1) if ":" in dec else userinfo.split(":", 1)
        else:
            pad = "=" * (-len(raw) % 4)
            dec = base64.b64decode(raw + pad).decode("utf-8", errors="ignore")
            userinfo, hostport = dec.rsplit("@", 1)
            method, pwd = userinfo.split(":", 1)
        host, port_s = hostport.rsplit(":", 1)
        host = host.strip("[]")
        port = int(port_s)
        if not host or not method or not pwd:
            return None
        outbound = {
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": host, "port": port, "method": method, "password": pwd}]},
            "streamSettings": {"network": "tcp", "security": "none"}
        }
        return outbound, host, port, (name or f"{host}:{port}")[:45]
    except Exception:
        return None

def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

def test_with_xray(uri, worker_port):
    if uri.startswith("vless://"):
        parsed = parse_vless(uri)
    elif uri.startswith("vmess://"):
        parsed = parse_vmess(uri)
    elif uri.startswith("trojan://"):
        parsed = parse_trojan(uri)
    elif uri.startswith("ss://"):
        parsed = parse_ss(uri)
    else:
        return None
    if not parsed:
        return None
    outbound, host, port, name = parsed

    cfg = {
        "log": {"loglevel": "error"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": worker_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False}
        }],
        "outbounds": [outbound]
    }
    cfg_path = f"/tmp/xray_cfg_{worker_port}.json"
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)

    proc = None
    try:
        proc = subprocess.Popen(
            [XRAY_PATH, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        deadline = time.time() + 1.5
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                return None
            try:
                with socket.create_connection(("127.0.0.1", worker_port), timeout=0.2):
                    ready = True
                    break
            except Exception:
                time.sleep(0.05)
        if not ready:
            return None

        t0 = time.time()
        s = socket.create_connection(("127.0.0.1", worker_port), timeout=3.0)
        s.settimeout(3.0)
        try:
            s.sendall(b"\x05\x01\x00")
            if recv_exact(s, 2) != b"\x05\x00":
                return None
            req = b"\x05\x01\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 80)
            s.sendall(req)
            resp = s.recv(10)
            if len(resp) < 2 or resp[1] != 0:
                return None
            s.sendall(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n")
            data = s.recv(128)
            if not data or b"HTTP/" not in data:
                return None
            ping = max(1, int((time.time() - t0) * 1000))
        finally:
            s.close()
        return {"ping": ping, "name": name, "uri": uri}
    except Exception:
        return None
    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=1)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            os.remove(cfg_path)
        except Exception:
            pass

def update_github_file(content):
    if not GITHUB_TOKEN:
        return 0, "GITHUB_TOKEN отсутствует"
    url = f"https://api.github.com/repos/{REPO}/contents/{FILE_PATH}"
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
    }
    r = requests.get(url, headers=headers)
    sha = r.json().get("sha") if r.status_code == 200 else None
    payload = {
        "message": "Update best configs via Vercel (Xray test)",
        "content": base64.b64encode(content.encode()).decode(),
    }
    if sha:
        payload["sha"] = sha
    r = requests.put(url, headers=headers, json=payload)
    return r.status_code, r.text[:200]

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        xray_ok = ensure_xray()
        uris, source_count = download_configs()
        prev = get_prev_data()
        old_items = prev.get("items", [])[:4]
        old_uris = [x["uri"] for x in old_items if isinstance(x, dict) and x.get("uri")]
        cursor = int(prev.get("cursor", 0)) if isinstance(prev, dict) else 0

        batch_size = 36
        if uris:
            batch = []
            for i in range(batch_size):
                batch.append(uris[(cursor + i) % len(uris)])
            new_cursor = (cursor + batch_size) % len(uris)
        else:
            batch = []
            new_cursor = 0

        candidates = list(dict.fromkeys(old_uris + batch))

        q_ports = queue.Queue()
        for p in range(10810, 10830):
            q_ports.put(p)

        def run_one(u):
            if not xray_ok:
                return None
            try:
                p = q_ports.get(timeout=2)
            except Exception:
                return None
            try:
                return test_with_xray(u, p)
            finally:
                q_ports.put(p)

        results = []
        if xray_ok and candidates:
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                for res in ex.map(run_one, candidates):
                    if res:
                        results.append(res)

        results.sort(key=lambda x: x["ping"])
        top = results[:10]

        items = []
        lines = []
        for i, item in enumerate(top, 1):
            lines.append(f"{i}. [{item['ping']} ms] {item['name']}\n{item['uri']}")
            items.append(item)

        if lines:
            text = "\n\n".join(lines)
        else:
            text = "Рабочих конфигов через Xray сейчас не найдено."

        payload = json.dumps(
            {"text": text, "items": items, "cursor": new_cursor},
            ensure_ascii=False, indent=2
        )
        gh_status, gh_info = update_github_file(payload)

        response = {
            "status": "ok",
            "xray_ok": xray_ok,
            "downloaded": len(uris),
            "tested": len(candidates),
            "alive": len(results),
            "items_saved": len(items),
            "cursor": new_cursor,
            "github_status": gh_status,
            "github_info": gh_info,
        }
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(response, ensure_ascii=False).encode())
