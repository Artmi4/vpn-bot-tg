from http.server import BaseHTTPRequestHandler
import json, os, socket, time, urllib.parse
import concurrent.futures
import requests
import base64

REPO = "Artmi4/vpn-bot-tg"
FILE_PATH = "best_configs.json"
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")

SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt",
]

def download_configs():
    uris = []
    for url in SOURCES:
        try:
            r = requests.get(url, timeout=20)
            if r.status_code == 200:
                for line in r.text.splitlines():
                    line = line.strip()
                    if line.startswith(("vless://", "vmess://", "trojan://", "ss://")):
                        uris.append(line)
        except Exception as e:
            print("Ошибка скачивания", url, e)
    return list(dict.fromkeys(uris))

def tcp_ping(host, port, timeout=2.0):
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return int((time.time() - start) * 1000)
    except Exception:
        return None

def check_uri(uri):
    try:
        u = urllib.parse.urlparse(uri)
        host = u.hostname
        port = u.port or 443
        if not host:
            return None
        ping = tcp_ping(host, int(port))
        if ping is None:
            return None
        name = urllib.parse.unquote(u.fragment) or f"{host}:{port}"
        return {"ping": ping, "name": name[:30], "uri": uri}
    except Exception:
        return None

def update_github_file(content):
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
    print("GitHub update status:", r.status_code)

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        uris = download_configs()
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
            for res in ex.map(check_uri, uris):
                if res:
                    results.append(res)

        results.sort(key=lambda x: x["ping"])
        top = results[:15]

        lines = []
        for i, item in enumerate(top, 1):
            lines.append(f"{i}. [{item['ping']} ms] {item['name']}\n{item['uri']}")

        text = "\n\n".join(lines) if lines else "Рабочих конфигов сейчас не найдено."
        update_github_file(json.dumps({"text": text}, ensure_ascii=False, indent=2))

        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"status": "ok", "alive": len(results)}).encode())
