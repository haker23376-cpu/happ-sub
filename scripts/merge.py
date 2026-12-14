#!/usr/bin/env python3
"""
happ-sub merger — собирает конфиги из нескольких подписок в одну.

Выход совместим с Happ / v2rayN / Xray: base64-строка со списком ссылок.

Зависимости: только стандартная библиотека (Python 3.10+).

Пример:
    python scripts/merge.py --sources sources.txt --out dist
    python scripts/merge.py --sources sources.txt --out dist --check --drop-dead
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html as html_lib
import json
import re
import socket
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) happ-sub/1.0"

CONFIG_SCHEMES = (
    "vless", "vmess", "trojan", "ss", "ssr",
    "hysteria", "hysteria2", "hy2", "tuic",
    "wireguard", "wg", "juicity", "anytls",
)
CONFIG_RE = re.compile(r"^(?:" + "|".join(CONFIG_SCHEMES) + r")://", re.IGNORECASE)
TG_PROXY_RE = re.compile(r"(?:tg://proxy\?|t\.me/proxy\?)", re.IGNORECASE)

# Поиск ссылок внутри свободного текста / HTML-страницы.
CONFIG_ANY_RE = re.compile(
    r"(?i)(?:^|[\s\"'(])((?:"
    + "|".join(CONFIG_SCHEMES)
    + r")://[^\s\"'<>]+)"
)
TG_PROXY_ANY_RE = re.compile(r"(?i)(?:tg://proxy\?|https://t\.me/proxy\?)[^\s\"'<>]+")

# Источник вида tg:channel_name или https://t.me/channel_name
TG_SOURCE_RE = re.compile(
    r"^(?:tg:|https?://t\.me/(?:s/)?)([A-Za-z0-9_]{4,})(?:[/?#].*)?$", re.IGNORECASE
)

# Протоколы поверх UDP: TCP-проверка к ним неприменима.
UDP_ONLY = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg", "juicity", "anytls"}


# --------------------------------------------------------------------------- #
#  base64 / разбор подписки
# --------------------------------------------------------------------------- #

def b64decode_loose(data: str) -> bytes | None:
    """base64 с поддержкой urlsafe-алфавита и отсутствующего padding."""
    s = re.sub(r"\s+", "", data or "")
    if not s:
        return None
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        return None


def decode_subscription(text: str) -> str:
    """Если тело — base64, раскодировать; иначе вернуть как есть."""
    body = (text or "").strip()
    if not body:
        return ""
    if "://" in body:
        return body
    decoded = b64decode_loose(body)
    if decoded is None:
        return body
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError:
        return decoded.decode("latin-1", "replace")


def split_links(text: str) -> tuple[list[str], list[str]]:
    """Делит текст на конфиги прокси и ссылки MTProto-прокси Telegram."""
    configs: list[str] = []
    proxies: list[str] = []
    for line in text.splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if CONFIG_RE.match(line):
            configs.append(line)
        elif TG_PROXY_RE.search(line):
            proxies.append(line)
    return configs, proxies


# --------------------------------------------------------------------------- #
#  загрузка источников
# --------------------------------------------------------------------------- #

def fetch(url: str, timeout: float) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(8 * 1024 * 1024)
    return raw.decode("utf-8", "replace")


def fetch_telegram(channel: str, timeout: float, pages: int) -> str:
    """Публичный веб-превью канала: https://t.me/s/<channel> (без логина)."""
    chunks: list[str] = []
    before = None
    for _ in range(max(1, pages)):
        url = f"https://t.me/s/{channel}"
        if before is not None:
            url += f"?before={before}"
        page = fetch(url, timeout)
        chunks.append(page)
        ids = [int(x) for x in re.findall(r'data-post="[^"/]+/(\d+)"', page)]
        if not ids:
            break
        before = min(ids)
    return "\n".join(chunks)


def read_source(src: str, timeout: float, tg_pages: int = 1) -> tuple[str, bool]:
    """Возвращает (текст, это_html)."""
    match = TG_SOURCE_RE.match(src)
    if match:
        return fetch_telegram(match.group(1), timeout, tg_pages), True
    if src.startswith("file:"):
        return Path(src[5:]).expanduser().read_text(encoding="utf-8", errors="replace"), False
    if src.startswith(("http://", "https://")):
        return fetch(src, timeout), False
    return Path(src).expanduser().read_text(encoding="utf-8", errors="replace"), False


def extract_html(html: str, max_age_hours: float = 0) -> tuple[list[str], list[str]]:
    """Вытаскивает ссылки из HTML-превью Telegram."""
    if max_age_hours > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
        kept_blocks = []
        for block in re.split(r'<div class="tgme_widget_message[^"]*"', html):
            found = re.search(r'datetime="([^"]+)"', block)
            if found:
                try:
                    moment = datetime.fromisoformat(found.group(1).replace("Z", "+00:00"))
                    if moment < cutoff:
                        continue
                except ValueError:
                    pass
            kept_blocks.append(block)
        html = "\n".join(kept_blocks)

    text = html_lib.unescape(html)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"<[^>]+>", "\n", text)
    configs = [m.group(1).strip() for m in CONFIG_ANY_RE.finditer(text)]
    proxies = [m.group(0).strip() for m in TG_PROXY_ANY_RE.finditer(text)]
    return configs, proxies


# --------------------------------------------------------------------------- #
#  дедупликация и проверка доступности
# --------------------------------------------------------------------------- #

def config_key(link: str):
    """Стабильный ключ конфига: протокол + сервер + порт + идентификатор."""
    try:
        if link.lower().startswith("vmess://"):
            dec = b64decode_loose(link.split("://", 1)[1])
            data = json.loads(dec) if dec else {}
            return (
                "vmess",
                str(data.get("add", "")).lower(),
                int(data.get("port", 0) or 0),
                str(data.get("id", "")),
            )
        parts = urllib.parse.urlsplit(link)
        return (
            parts.scheme.lower(),
            (parts.hostname or "").lower(),
            parts.port or 0,
            parts.username or "",
        )
    except Exception:
        return ("raw", link)


def host_port(link: str):
    try:
        if link.lower().startswith("vmess://"):
            dec = b64decode_loose(link.split("://", 1)[1])
            data = json.loads(dec) if dec else {}
            return data.get("add"), int(data.get("port", 0) or 0)
        parts = urllib.parse.urlsplit(link)
        if parts.hostname and parts.port:
            return parts.hostname, parts.port
    except Exception:
        pass
    return None, None


def probe(link: str, timeout: float) -> bool:
    scheme = link.split("://", 1)[0].lower()
    if scheme in UDP_ONLY:
        return True  # TCP-проверка не имеет смысла — не отбрасываем
    host, port = host_port(link)
    if not host or not port:
        return True
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# --------------------------------------------------------------------------- #
#  main
# --------------------------------------------------------------------------- #

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Собирает несколько подписок в одну для Happ.")
    ap.add_argument("--sources", default="sources.txt", help="файл со списком источников")
    ap.add_argument("--out", default="dist", help="папка для результата")
    ap.add_argument("--timeout", type=float, default=15, help="таймаут загрузки источника, сек")
    ap.add_argument("--check", action="store_true", help="TCP-проверка доступности серверов")
    ap.add_argument("--drop-dead", action="store_true", help="убрать недоступные (требует --check)")
    ap.add_argument("--probe-timeout", type=float, default=4, help="таймаут TCP-проверки, сек")
    ap.add_argument("--jobs", type=int, default=32, help="потоков для проверки")
    ap.add_argument("--fetch-jobs", type=int, default=16, help="потоков для загрузки источников")
    ap.add_argument("--tg-pages", type=int, default=1, help="страниц веб-превью Telegram на канал")
    ap.add_argument("--max-age-hours", type=float, default=0, help="брать только сообщения не старше N часов")
    args = ap.parse_args(argv)

    src_path = Path(args.sources)
    if not src_path.exists():
        print(f"Нет файла источников: {src_path}", file=sys.stderr)
        return 2

    sources = []
    for line in src_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        sources.append(line)

    if not sources:
        print("В файле источников нет ни одной строки.", file=sys.stderr)
        return 2

    # Источники-списки: строка "list:файл.txt" разворачивается в источники из файла.
    expanded: list[str] = []
    for src in sources:
        if src.lower().startswith("list:"):
            try:
                inner = Path(src[5:]).expanduser().read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                print(f"[FAIL] {src} -> {type(exc).__name__}: {exc}")
                continue
            added = 0
            for line in inner.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                expanded.append(line)
                added += 1
            print(f"[LIST] {src} -> {added} источников")
        else:
            expanded.append(src)
    sources = expanded

    def load(src: str):
        try:
            text, is_html = read_source(src, args.timeout, args.tg_pages)
            return src, text, is_html, None
        except Exception as exc:  # noqa: BLE001
            return src, "", False, f"{type(exc).__name__}: {exc}"

    # Качаем источники параллельно: их много и часть висит до таймаута.
    with ThreadPoolExecutor(max_workers=max(1, args.fetch_jobs)) as pool:
        loaded = list(pool.map(load, sources))

    all_configs: list[str] = []
    seen_keys: set = set()
    all_proxies: list[str] = []
    seen_proxies: set[str] = set()
    tg_configs: list[str] = []
    tg_keys: set = set()
    report: list[dict] = []

    for src, text, is_html, error in loaded:
        entry = {"source": src, "ok": False, "configs": 0, "proxies": 0, "error": error}
        if not error:
            try:
                if is_html:
                    configs, proxies = extract_html(text, args.max_age_hours)
                    if args.max_age_hours and not configs:
                        configs, proxies = extract_html(text, 0)  # предохранитель от пустоты
                else:
                    configs, proxies = split_links(decode_subscription(text))
                entry["ok"] = True
                entry["configs"] = len(configs)
                entry["proxies"] = len(proxies)
                for link in configs:
                    key = config_key(link)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        all_configs.append(link)
                for proxy in proxies:
                    pkey = re.sub(r"\s+", "", proxy.lower())
                    if pkey not in seen_proxies:
                        seen_proxies.add(pkey)
                        all_proxies.append(proxy)
                if TG_SOURCE_RE.match(src):
                    # Свежие конфиги из Telegram проверяются в первую очередь.
                    for link in configs:
                        key = config_key(link)
                        if key not in tg_keys:
                            tg_keys.add(key)
                            tg_configs.append(link)
            except Exception as exc:  # noqa: BLE001
                entry["error"] = f"{type(exc).__name__}: {exc}"
        report.append(entry)
        status = "OK  " if entry["ok"] else "FAIL"
        tail = f" ({entry['error']})" if entry["error"] else ""
        print(f"[{status}] {src} -> {entry['configs']} configs, {entry['proxies']} proxies{tail}")

    alive = [True] * len(all_configs)
    if args.check and all_configs:
        print(f"[ .. ] TCP-проверка {len(all_configs)} конфигов ...")
        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            alive = list(pool.map(lambda link: probe(link, args.probe_timeout), all_configs))
        print(f"[ OK ] Живых: {sum(alive)}/{len(all_configs)}")

    final = all_configs
    if args.check and args.drop_dead:
        final = [link for link, ok in zip(all_configs, alive) if ok]

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    plain = "\n".join(final) + ("\n" if final else "")
    (out / "sub-plain.txt").write_text(plain, encoding="utf-8")
    (out / "sub.txt").write_text(base64.b64encode(plain.encode("utf-8")).decode() + "\n", encoding="utf-8")
    (out / "tg-proxies.txt").write_text(
        "\n".join(all_proxies) + ("\n" if all_proxies else ""), encoding="utf-8"
    )
    (out / "tg-fresh.txt").write_text(
        "\n".join(tg_configs) + ("\n" if tg_configs else ""), encoding="utf-8"
    )

    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": report,
        "total": len(all_configs),
        "output": len(final),
        "alive": sum(alive) if args.check else None,
        "tg_proxies": len(all_proxies),
        "tg_fresh": len(tg_configs),
        "fingerprint": hashlib.sha256(
            ("\n".join(final) + "\n##\n" + "\n".join(all_proxies)).encode("utf-8")
        ).hexdigest()[:16],
    }
    (out / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print(f"\nГотово: {len(final)} конфигов -> {out / 'sub.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
