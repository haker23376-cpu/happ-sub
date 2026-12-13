#!/usr/bin/env python3
"""
Импорт прокси-ссылок и подписок из Telegram — под твоим аккаунтом, локально.

Скрипт не хранит пароли: Telethon просит номер и код в терминале при первом
запуске и сохраняет только файл сессии (happ_import.session).

Подготовка:
    pip install telethon
    https://my.telegram.org -> API development tools -> api_id / api_hash

Переменные окружения (PowerShell):
    $env:TG_API_ID   = "123456"
    $env:TG_API_HASH = "abcdef..."
    $env:TG_SESSION  = "happ_import"      # имя файла сессии, опционально

Запуск:
    python scripts/telegram_import.py --chats @channel1 @channel2 --limit 1000

Результат:
    imported.txt      — все найденные конфиги (vless/vmess/...)
    sources.auto.txt  — http(s)-ссылки, содержимое которых оказалось подпиской
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen

from telethon import TelegramClient

CONFIG_RE = re.compile(
    r"(?i)\b(?:vless|vmess|trojan|ssr?|hysteria2?|hy2|tuic|wireguard|wg|juicity|anytls)://[^\s\"'<>]+"
)
TGPROXY_RE = re.compile(r"(?i)(?:tg://proxy\?|https://t\.me/proxy\?)[^\s\"'<>]+")
URL_RE = re.compile(r"https?://[^\s\"'<>]+")

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) happ-sub/1.0"


def is_subscription(url: str, timeout: float = 10.0) -> bool:
    """Похоже ли содержимое ссылки на подписку (base64 или список конфигов)."""
    try:
        req = Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
        with urlopen(req, timeout=timeout) as resp:
            body = resp.read(2 * 1024 * 1024).decode("utf-8", "replace")
    except Exception:
        return False
    if "://" in body and CONFIG_RE.search(body):
        return True
    # base64: раскодируем и ищем схему
    compact = re.sub(r"\s+", "", body)
    if len(compact) < 16:
        return False
    compact = compact.replace("-", "+").replace("_", "/")
    compact += "=" * (-len(compact) % 4)
    try:
        import base64

        raw = base64.b64decode(compact, validate=True).decode("utf-8", "replace")
    except Exception:
        return False
    return bool(CONFIG_RE.search(raw))


async def collect(chats: list[str], limit: int, check_subs: bool) -> None:
    api_id = int(os.environ.get("TG_API_ID", "0") or 0)
    api_hash = os.environ.get("TG_API_HASH", "")
    session = os.environ.get("TG_SESSION", "happ_import")

    if not api_id or not api_hash:
        raise SystemExit(
            "Не заданы TG_API_ID и TG_API_HASH.\n"
            "Получи их на https://my.telegram.org и выставь переменные окружения."
        )

    configs: dict[str, None] = {}
    proxies: dict[str, None] = {}
    urls: dict[str, None] = {}

    async with TelegramClient(session, api_id, api_hash) as client:
        for chat in chats:
            print(f"[ .. ] {chat}")
            count = 0
            async for msg in client.iter_messages(chat, limit=limit):
                text = msg.message or ""
                if not text:
                    continue
                count += 1
                for match in CONFIG_RE.findall(text):
                    configs[match] = None
                for match in TGPROXY_RE.findall(text):
                    proxies[match] = None
                for match in URL_RE.findall(text):
                    urls[match] = None
            print(f"[ OK ] {chat}: прочитано {count} сообщений")

    subs: list[str] = []
    if check_subs and urls:
        print(f"[ .. ] Проверяю {len(urls)} http(s)-ссылок на подписку ...")
        with ThreadPoolExecutor(max_workers=16) as pool:
            flags = list(pool.map(is_subscription, urls.keys()))
        subs = [url for url, ok in zip(urls.keys(), flags) if ok]
        print(f"[ OK ] Подписок найдено: {len(subs)}")

    Path("imported.txt").write_text(
        "\n".join(configs) + ("\n" if configs else ""), encoding="utf-8"
    )
    Path("sources.auto.txt").write_text(
        "\n".join(subs) + ("\n" if subs else ""), encoding="utf-8"
    )
    Path("tg-proxies-imported.txt").write_text(
        "\n".join(proxies) + ("\n" if proxies else ""), encoding="utf-8"
    )

    print(f"\nКонфигов: {len(configs)}")
    print(f"MTProto-прокси: {len(proxies)}")
    print(f"Подписок: {len(subs)}")
    print("Добавь 'file:imported.txt' в sources.txt, чтобы включить их в сборку.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Импорт прокси-ссылок из Telegram.")
    ap.add_argument("--chats", nargs="+", required=True, help="@username или ссылка на канал")
    ap.add_argument("--limit", type=int, default=500, help="сколько сообщений читать с канала")
    ap.add_argument("--check-subs", action="store_true", help="проверять http(s)-ссылки на подписки")
    args = ap.parse_args()
    asyncio.run(collect(args.chats, args.limit, args.check_subs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
