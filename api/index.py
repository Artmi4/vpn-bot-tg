from http.server import BaseHTTPRequestHandler
import json, os, socket, struct, subprocess, time, urllib.parse, base64, zipfile, threading, queue
import concurrent.futures
import requests

REPO = "Artmi4/vpn-bot-tg"
FILE_PATH = "best_configs.json"
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
ADMIN_CHAT_ID = os.environ.get("ADMIN_CHAT_ID")

SOURCE_REPOS = [
    "igareck/vpn-configs-for-russia",
    "BIN-Network/Free-VPN-Configs",
    "Hidashimora/free-vpn-anti-rkn",
]

FALLBACK_URLS = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Cable.txt",
    "https://raw.githubusercontent.com/BIN-Network/Free-VPN-Configs/main/catalog/all.txt",
]

XRAY_URL = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"
XRAY_PATH = "/tmp/xray_bin"
_xray_lock = threading.Lock()

def send_telegram(text):
    if not TELEGRAM_BOT_TOKEN or not ADMIN_CHAT_ID:
        return False
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={
                "chat_id": ADMIN_CHAT_ID,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True
            },
            timeout=10
        )
        return r.status_code == 200
    except Exception as e:
        print("Telegram notify error:", e)
        return False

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
    for repo in SOURCE_REPOS:
        found = False
        for branch in ("main", "master"):
            try:
                api = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
                r = requests.get(api, timeout=15)
                if r.status_code == 200:
                    for item in r.json().get("tree", []):
                        path = item.get("path", "")
                        if path.endswith(".txt") and item.get("type") == "blob":
                            raw = f"https://raw.githubusercontent.com/{repo}/{branch}/{urllib.parse.quote(path)}"
                            urls.append(raw)
                            found = True
                    if found:
                        break
            except Exception as e:
                print("Ошибка листинга:", repo, branch, e)
    urls = list(dict.fromkeys(urls))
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
    for url in urls[:40]:
        try:
            r = requests.get(url, timeout=12)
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

def parse_any(uri):
    if uri.startswith("vless://"):
        return parse_vless(uri)
    if uri.startswith("vmess://"):
        return parse_vmess(uri)
    if uri.startswith("trojan://"):
        return parse_trojan(uri)
    if uri.startswith("ss://"):
        return parse_ss(uri)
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
    parsed = parse_any(uri)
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
        deadline = time.time() + 1.0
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

        for target_host_str, req_path in [("ya.ru", "/"), ("www.gstatic.com", "/generate_204")]:
            t0 = time.time()
            s = None
            try:
                s = socket.create_connection(("127.0.0.1", worker_port), timeout=2.5)
                s.settimeout(2.5)
                s.sendall(b"\x05\x01\x00")
                if recv_exact(s, 2) != b"\x05\x00":
                    continue
                th = target_host_str.encode()
                req = b"\x05\x01\x00\x03" + bytes([len(th)]) + th + struct.pack("!H", 80)
                s.sendall(req)
                resp = s.recv(10)
                if len(resp) < 2 or resp[1] != 0:
                    continue
                s.sendall(
                    f"GET {req_path} HTTP/1.1\r\nHost: {target_host_str}\r\nConnection: close\r\n\r\n".encode()
                )
                data = s.recv(128)
                if data and data.startswith(b"HTTP/"):
                    ping = max(1, int((time.time() - t0) * 1000))
                    return {"ping": ping, "name": name, "uri": uri, "verified": True}
            except Exception:
                pass
            finally:
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
        return None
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
        "message": "Update best configs via Vercel (ya.ru + gstatic test)",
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
        prev = get_prev_data() if isinstance(get_prev_data(), dict) else {}
        cursor = int(prev.get("cursor", 0))

        batch_size = 45
        if uris:
            batch = [uris[(cursor + i) % len(uris)] for i in range(min(batch_size, len(uris)))]
            new_cursor = (cursor + batch_size) % len(uris)
        else:
            batch = []
            new_cursor = 0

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
        if xray_ok and batch:
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                for res in ex.map(run_one, batch):
                    if res:
                        results.append(res)

        results.sort(key=lambda x: x["ping"])
        top = results[:8]

        items = list(top)
        if not items and batch:
            # Fallback: сохраняем 5 кандидатов без проверки, чтобы бот не оставался пустым
            for u in batch[:5]:
                parsed = parse_any(u)
                if parsed:
                    _, _, _, name = parsed
                    items.append({"ping": 0, "name": name, "uri": u, "verified": False})

        lines = []
        for i, item in enumerate(items, 1):
            if item.get("verified", True):
                lines.append(f"{i}. [{item['ping']} ms] {item['name']}\n{item['uri']}")
            else:
                lines.append(f"{i}. [кандидат, не проверен] {item['name']}\n{item['uri']}")

        if lines:
            text = "\n\n".join(lines)
        else:
            text = "Конфиги не скачались — проверь исходные репозитории."

        payload = json.dumps(
            {"text": text, "items": items, "cursor": new_cursor},
            ensure_ascii=False, indent=2
        )
        gh_status, gh_info = update_github_file(payload)

        prev_items = prev.get("items", []) if isinstance(prev, dict) else []
        prev_uris = {x.get("uri") for x in prev_items if isinstance(x, dict) and x.get("uri")}
        new_items = [it for it in top if it["uri"] not in prev_uris]

        if new_items:
            notify_lines = []
            for i, it in enumerate(new_items[:5], 1):
                safe_name = (it["name"] or "Server").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                safe_uri = it["uri"].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                notify_lines.append(f"{i}. ⚡ <b>{it['ping']} ms</b> — {safe_name}\n<pre>{safe_uri}</pre>")
            notify_text = (
                f"🆕 <b>Найдены новые рабочие конфиги ({len(new_items)})</b>\n\n"
                + "\n\n".join(notify_lines)
                + "\n\nНажми на блок со ссылкой, чтобы скопировать."
            )
            send_telegram(notify_text)

        response = {
            "status": "ok",
            "xray_ok": xray_ok,
            "sources": source_count,
            "downloaded": len(uris),
            "tested": len(batch),
            "alive": len(results),
            "items_saved": len(items),
            "new_notified": len(new_items),
            "cursor": new_cursor,
            "github_status": gh_status,
            "github_info": gh_info,
        }
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(response, ensure_ascii=False).encode())
