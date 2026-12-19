import base64, json, os, re, socket, subprocess, time, urllib.parse
import concurrent.futures
import requests

# Ссылки на txt-подписки из репозитория igareck/vpn-configs-for-russia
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
    # Убираем дубликаты
    return list(dict.fromkeys(uris))

def parse_vless_trojan(uri):
    u = urllib.parse.urlparse(uri)
    params = urllib.parse.parse_qs(u.query)
    return u.scheme, u.username, u.hostname, u.port or 443, params

def tcp_ping(host, port, timeout=2.0):
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return int((time.time() - start) * 1000)
    except Exception:
        return None

def check_uri(uri):
    try:
        scheme, user, host, port, params = parse_vless_trojan(uri)
        if not host:
            return None
        ping = tcp_ping(host, int(port))
        if ping is None:
            return None
        # Извлекаем имя из #fragment
        name = urllib.parse.unquote(urllib.parse.urlparse(uri).fragment) or f"{host}:{port}"
        return {"ping": ping, "name": name[:30], "uri": uri}
    except Exception:
        return None

def main():
    uris = download_configs()
    print(f"Скачано конфигов: {len(uris)}")
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        for res in ex.map(check_uri, uris):
            if res:
                results.append(res)
    results.sort(key=lambda x: x["ping"])
    top = results[:15]
    print(f"Живых: {len(results)}, берём топ: {len(top)}")
    lines = []
    for i, item in enumerate(top, 1):
        lines.append(f"{i}. [{item['ping']} ms] {item['name']}\n{item['uri']}")
    text = "\n\n".join(lines) if lines else "Рабочих конфигов сейчас не найдено."
    with open("best_configs.json", "w", encoding="utf-8") as f:
        json.dump({"text": text}, f, ensure_ascii=False, indent=2)

if __name__ == "__main__":
    main()
