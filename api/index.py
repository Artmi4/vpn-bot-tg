from http.server import BaseHTTPRequestHandler
import json, os, socket, time, urllib.parse, base64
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

def get_source_urls():
    urls = []
    api_url = f"https://api.github.com/repos/{SOURCE_REPO}/contents"
    try:
        r = requests.get(api_url, timeout=15)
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

def tcp_ping(host, port, timeout=1.5):
    start = time.time()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return int((time.time() - start) * 1000)
    except Exception:
        return None

def parse_host_port(uri):
    if uri.startswith("vmess://"):
        b64 = uri[len("vmess://"):].split("#")[0]
        try:
            data = json.loads(base64.b64decode(b64 + "===").decode("utf-8", errors="ignore"))
            return data.get("add"), int(data.get("port", 443)), data.get("ps") or data.get("add")
        except Exception:
            return None, None, None

    if uri.startswith("ss://") and "@" not in uri:
        try:
            body = uri[len("ss://"):].split("#")[0]
            decoded = base64.b64decode(body + "===").decode("utf-8", errors="ignore")
            hostport = decoded.split("@")[-1]
            host, port = hostport.split(":")
            name = urllib.parse.unquote(uri.split("#")[-1]) if "#" in uri else f"{host}:{port}"
            return host, int(port), name
        except Exception:
            return None, None, None

    u = urllib.parse.urlparse(uri)
    host = u.hostname
    port = u.port or 443
    name = urllib.parse.unquote(u.fragment) if u.fragment else f"{host}:{port}"
    return host, int(port), name

def check_uri(uri):
    try:
        host, port, name = parse_host_port(uri)
        if not host or not port:
            return None
        ping = tcp_ping(host, port)
        if ping is None:
            return None
        return {"ping": ping, "name": (name or f"{host}:{port}")[:30], "uri": uri}
    except Exception:
        return None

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
        "message": "Update best configs via Vercel",
        "content": base64.b64encode(content.encode()).decode(),
    }
    if sha:
        payload["sha"] = sha

    r = requests.put(url, headers=headers, json=payload)
    return r.status_code, r.text[:200]

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        uris, source_count = download_configs()
        sample = uris[:200]

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
            for res in ex.map(check_uri, sample):
                if res:
                    results.append(res)

        results.sort(key=lambda x: x["ping"])
        top = results[:10]

        lines = []
        items = []

        for i, item in enumerate(top, 1):
            lines.append(f"{i}. [{item['ping']} ms] {item['name']}\n{item['uri']}")
            items.append({
                "ping": item["ping"],
                "name": item["name"],
                "uri": item["uri"]
            })

        if lines:
            text = "\n\n".join(lines)
        elif uris:
            raw_lines = [f"{i}. {u}" for i, u in enumerate(uris[:5], 1)]
            text = "Серверы не ответили на пинг с Vercel. Первые конфиги без проверки:\n\n" + "\n\n".join(raw_lines)
            items = []
            for i, u in enumerate(uris[:5], 1):
                host, port, name = parse_host_port(u)
                items.append({
                    "ping": 0,
                    "name": (name or f"Конфиг #{i}")[:30],
                    "uri": u
                })
        else:
            text = "Конфиги не скачались — проверь исходный репозиторий."

        payload = json.dumps({"text": text, "items": items}, ensure_ascii=False, indent=2)
        gh_status, gh_info = update_github_file(payload)

        response = {
            "status": "ok",
            "sources": source_count,
            "downloaded": len(uris),
            "checked": len(sample),
            "alive": len(results),
            "items_saved": len(items),
            "github_status": gh_status,
            "github_info": gh_info,
        }
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(response, ensure_ascii=False).encode())
