#!/usr/bin/env python3
"""
Проверка конфигов настоящим соединением через xray-core.

TCP-порт может быть открыт, а конфиг — мёртвый (ключ отозван, транспорт не тот,
сервер режет запросы). Этот скрипт поднимает xray с конфигом как outbound,
дёргает через него тестовый URL и оставляет только те, что реально отвечают.

Поддержка: vless (tls/reality, ws/grpc/tcp), vmess, trojan, shadowsocks.
Hysteria2 / TUIC / WireGuard не поддерживаются xray — остаются без проверки.

Запуск:
    python scripts/check_xray.py --dist dist --jobs 8 --timeout 8
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import merge  # noqa: E402

TEST_URLS = [
    "http://cp.cloudflare.com/generate_204",
    "http://connectivitycheck.gstatic.com/generate_204",
    "https://www.gstatic.com/generate_204",
    "http://detectportal.firefox.com/success.txt",
]
SKIP_SCHEMES = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg", "juicity", "anytls", "ssr"}
XRAY_VERSION = "v25.3.6"


# --------------------------------------------------------------------------- #
#  xray-core
# --------------------------------------------------------------------------- #

def ensure_xray(bin_dir: Path) -> Path:
    exe = "xray.exe" if os.name == "nt" else "xray"
    target = bin_dir / exe
    if target.exists():
        return target

    platform = "windows-64" if os.name == "nt" else "linux-64"
    url = f"https://github.com/XTLS/Xray-core/releases/download/{XRAY_VERSION}/Xray-{platform}.zip"
    print(f"Скачиваю xray-core: {url}")
    bin_dir.mkdir(parents=True, exist_ok=True)
    archive = bin_dir / "xray.zip"
    req = urllib.request.Request(url, headers={"User-Agent": "happ-sub/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        archive.write_bytes(resp.read())
    with zipfile.ZipFile(archive) as zf:
        zf.extract(exe, bin_dir)
    archive.unlink(missing_ok=True)
    if os.name != "nt":
        target.chmod(0o755)
    return target


# --------------------------------------------------------------------------- #
#  парсеры ссылок -> outbound xray
# --------------------------------------------------------------------------- #

def _q(query: str, key: str, default: str = "") -> str:
    values = urllib.parse.parse_qs(query, keep_blank_values=True).get(key)
    return values[0] if values else default


def _raw(query: str, key: str, default: str = "") -> str:
    """Значение как есть, без percent-декодирования: путь должен уходить в запрос закодированным."""
    for part in query.split("&"):
        name, _, value = part.partition("=")
        if name == key:
            return value
    return default


def _stream(security: str, network: str, query: str, host: str) -> dict:
    stream: dict = {"network": "tcp"}
    if network in ("ws",):
        stream = {
            "network": "ws",
            "wsSettings": {
                "path": _q(query, "path", "/") or "/",
                "headers": {"Host": _q(query, "host", host) or host},
            },
        }
    elif network in ("grpc", "gun"):
        stream = {
            "network": "grpc",
            "grpcSettings": {"serviceName": _q(query, "serviceName", _q(query, "path", ""))},
        }
    elif network in ("http", "h2"):
        stream = {
            "network": "http",
            "httpSettings": {
                "path": _q(query, "path", "/") or "/",
                "host": [_q(query, "host", host) or host],
            },
        }
    elif network == "httpupgrade":
        stream = {
            "network": "httpupgrade",
            "httpupgradeSettings": {
                "path": _q(query, "path", "/") or "/",
                "host": _q(query, "host", host) or host,
            },
        }
    elif network in ("xhttp", "splithttp"):
        stream = {
            "network": "xhttp",
            "xhttpSettings": {
                "path": _q(query, "path", "/") or "/",
                "host": _q(query, "host", host) or host,
            },
        }

    if security == "tls":
        tls = {"serverName": _q(query, "sni", host) or host, "allowInsecure": False}
        fingerprint = _q(query, "fp")
        if fingerprint:
            tls["fingerprint"] = fingerprint
        alpn = _q(query, "alpn")
        if alpn:
            tls["alpn"] = alpn.split(",")
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": _q(query, "sni", host) or host,
            "fingerprint": _q(query, "fp", "chrome") or "chrome",
            "publicKey": _q(query, "pbk"),
            "shortId": _q(query, "sid"),
            "spiderX": "",
        }
    else:
        stream["security"] = "none"
    return stream


def parse_link(link: str) -> dict | None:
    scheme = link.split("://", 1)[0].lower()
    if scheme in SKIP_SCHEMES:
        return None
    try:
        if scheme == "vless":
            parts = urllib.parse.urlsplit(link)
            query = parts.query
            user = urllib.parse.unquote(parts.username or "")
            host = parts.hostname or ""
            port = parts.port or 443
            user_obj = {"id": user, "encryption": "none"}
            flow = _q(query, "flow")
            if flow:
                user_obj["flow"] = flow
            return {
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]},
                "streamSettings": _stream(_q(query, "security", "none"), _q(query, "type", "tcp"), query, host),
            }

        if scheme == "vmess":
            raw = merge.b64decode_loose(link.split("://", 1)[1])
            data = json.loads(raw) if raw else {}
            host = str(data.get("add", ""))
            port = int(data.get("port", 443) or 443)
            net = str(data.get("net", "tcp") or "tcp")
            tls = str(data.get("tls", "") or "")
            stream_q = urllib.parse.urlencode({
                "path": data.get("path", "/") or "/",
                "host": data.get("host", "") or host,
                "sni": data.get("sni", "") or data.get("host", "") or host,
                "alpn": data.get("alpn", "") or "",
                "fp": data.get("fp", "") or "",
            })
            return {
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": data.get("id", ""),
                            "alterId": int(data.get("aid", 0) or 0),
                            "security": "auto",
                        }],
                    }]
                },
                "streamSettings": _stream("tls" if tls in ("tls", "reality") else "none", net, stream_q, host),
            }

        if scheme == "trojan":
            parts = urllib.parse.urlsplit(link)
            query = parts.query
            host = parts.hostname or ""
            port = parts.port or 443
            password = urllib.parse.unquote(parts.username or "")
            return {
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": port, "password": password}]},
                "streamSettings": _stream(_q(query, "security", "tls"), _q(query, "type", "tcp"), query, host),
            }

        if scheme == "ss":
            body = link[len("ss://"):].split("#", 1)[0].split("?", 1)[0]
            if "@" in body:
                userinfo, hostport = body.rsplit("@", 1)
                decoded = merge.b64decode_loose(userinfo)
                if decoded and b":" in decoded:
                    cred = decoded.decode("utf-8", "replace")
                else:
                    cred = urllib.parse.unquote(userinfo)
            else:
                decoded = merge.b64decode_loose(body)
                if not decoded:
                    return None
                cred, hostport = decoded.decode("utf-8", "replace").rsplit("@", 1)
            method, password = cred.split(":", 1)
            host, port_text = hostport.rsplit(":", 1)
            return {
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": host.strip("[]"),
                        "port": int(port_text),
                        "method": method,
                        "password": password,
                    }]
                },
            }
    except Exception:
        return None
    return None


# --------------------------------------------------------------------------- #
#  проверка
# --------------------------------------------------------------------------- #

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_ready(port: int, process: subprocess.Popen, limit: float) -> bool:
    """Ждём, пока xray поднимет локальный порт (или умрёт на плохом конфиге)."""
    end = time.time() + limit
    while time.time() < end:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def probe(xray: str, outbound: dict, timeout: float) -> tuple[bool, float]:
    """True, если через конфиг реально открылся тестовый URL. Второе — секунды.

    timeout — общий бюджет на один конфиг (запуск xray + все тестовые URL),
    а не таймаут на каждый URL: иначе мёртвый конфиг съедает 4x таймаут.
    """
    budget = max(2.0, timeout)
    port = free_port()
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "http",
            "settings": {"timeout": int(budget)},
        }],
        "outbounds": [outbound],
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
        json.dump(config, handle)
        config_path = handle.name

    started = time.time()
    deadline = started + budget
    process = subprocess.Popen(
        [xray, "run", "-c", config_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_ready(port, process, min(2.5, budget * 0.5)):
            return False, 0.0
        proxy = f"http://127.0.0.1:{port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        )
        for url in TEST_URLS:
            left = deadline - time.time()
            if left < 0.7:
                break
            try:
                request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                with opener.open(request, timeout=min(left, 4.0)) as response:
                    if 200 <= response.status < 400:
                        return True, round(time.time() - started, 2)
            except Exception:
                continue
        return False, 0.0
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
        Path(config_path).unlink(missing_ok=True)


def check_one(xray: str, outbound: dict, timeout: float, retries: int) -> tuple[bool, float]:
    for _ in range(max(1, retries)):
        ok, latency = probe(xray, outbound, timeout)
        if ok:
            return True, latency
    return False, 0.0


def main() -> int:
    ap = argparse.ArgumentParser(description="Проверка конфигов через xray.")
    ap.add_argument("--dist", default="dist")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--retries", type=int, default=2, help="попыток на конфиг (меньше ложных отбросов)")
    ap.add_argument("--limit", type=int, default=0, help="проверить только N первых (для теста)")
    ap.add_argument("--bin", default="bin")
    args = ap.parse_args()

    dist = Path(args.dist)
    plain_path = dist / "sub-plain.txt"
    meta_path = dist / "meta.json"
    if not plain_path.exists() or not meta_path.exists():
        print("Нет dist/sub-plain.txt или dist/meta.json — сначала merge.py", file=sys.stderr)
        return 2

    links = [line.strip() for line in plain_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    try:
        xray = ensure_xray(Path(args.bin))
    except Exception as exc:  # noqa: BLE001
        print(f"xray недоступен: {exc} — проверка пропущена", file=sys.stderr)
        return 0

    targets = links[: args.limit] if args.limit else links
    print(f"Проверяю {len(targets)} конфигов через xray, потоков: {args.jobs}")

    results: dict[str, bool] = {}
    latency: dict[str, float] = {}
    unknown: list[str] = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {}
        for link in targets:
            outbound = parse_link(link)
            if outbound is None:
                results[link] = True  # нечем проверить — оставляем
                unknown.append(link)
                continue
            futures[pool.submit(check_one, str(xray), outbound, args.timeout, args.retries)] = link
        done = 0
        for future, link in futures.items():
            try:
                ok, latency[link] = future.result()
            except Exception:
                ok = True
            results[link] = ok
            done += 1
            if done % 10 == 0:
                print(f"  {done}/{len(futures)}", flush=True)

    dead = {link for link, ok in results.items() if ok is False}
    kept = [link for link in links if link not in dead]
    # быстрые сверху: рабочие по возрастанию задержки, в конце непроверяемые протоколы
    kept.sort(key=lambda l: (0, latency.get(l, 99)) if l not in unknown else (1, 0))
    if not kept and links:
        print("Проверка отбросила всё — оставляю список без фильтра.")
        kept = links
        dead = set()

    plain = "\n".join(kept) + ("\n" if kept else "")
    plain_path.write_text(plain, encoding="utf-8")
    (dist / "sub.txt").write_text(
        base64.b64encode(plain.encode("utf-8")).decode() + "\n", encoding="utf-8"
    )

    proxies_path = dist / "tg-proxies.txt"
    proxies = proxies_path.read_text(encoding="utf-8") if proxies_path.exists() else ""

    meta["output"] = len(kept)
    meta["xray_checked"] = len(results)
    meta["xray_dead"] = len(dead)
    meta["fingerprint"] = hashlib.sha256(
        (plain + "\n##\n" + proxies).encode("utf-8")
    ).hexdigest()[:16]
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"Работают: {len(kept)} из {len(links)} (отброшено: {len(dead)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
