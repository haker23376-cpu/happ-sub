#!/usr/bin/env python3
"""
Отправка сводки и TG-прокси в Telegram через Bot API. Бесплатно.

Нужны две переменные окружения:
    TELEGRAM_BOT_TOKEN  — токен бота от @BotFather
    TELEGRAM_CHAT_ID    — куда слать (твой id, канал или группа)

Проверка:
    python scripts/notify.py --discover        # покажет id чатов, где бот видел сообщения
    python scripts/notify.py --dry-run         # покажет, что будет отправлено

Скрипт молча выходит с кодом 0, если токен или chat_id не заданы:
это позволяет держать шаг в workflow, пока секреты не добавлены.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

API = "https://api.telegram.org/bot{token}/{method}"
PROXIES_PER_MESSAGE = 15
DEFAULT_URL = "https://haker23376-cpu.github.io/happ-sub/sub.txt"


def call(token: str, method: str, payload: dict) -> dict:
    req = urllib.request.Request(
        API.format(token=token, method=method),
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8"))


def discover(token: str) -> int:
    result = call(token, "getUpdates", {})
    seen: set[tuple] = set()
    for update in result.get("result", []):
        message = update.get("message") or update.get("channel_post") or {}
        chat = message.get("chat") or {}
        if not chat:
            continue
        key = (
            chat.get("id"),
            chat.get("username") or chat.get("title") or chat.get("first_name") or "",
        )
        if key in seen:
            continue
        seen.add(key)
        print(f"{key[0]}\t{key[1]}")
    if not seen:
        print("Пусто. Напиши боту любое сообщение и запусти ещё раз.")
    return 0


def build_messages(meta: dict, proxies: list[str], url: str) -> list[dict]:
    total = meta.get("output", 0)
    proxy_count = meta.get("tg_proxies", len(proxies))
    when = (meta.get("generated_at") or "")[:16].replace("T", " ")

    header = (
        "<b>Подписка обновлена</b>\n"
        f"Конфигов: <b>{total}</b> · TG-прокси: <b>{proxy_count}</b>\n"
        f"UTC: {when}\n\n"
        f"<code>{url}</code>"
    )
    messages = [{
        "chat_id": None,
        "text": header,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": {
            "inline_keyboard": [[
                {"text": "Открыть подписку", "url": url},
                {"text": "Файл прокси", "url": url.rsplit("/", 1)[0] + "/tg-proxies.txt"},
            ]]
        },
    }]

    for start in range(0, len(proxies), PROXIES_PER_MESSAGE):
        chunk = proxies[start:start + PROXIES_PER_MESSAGE]
        if start == 0:
            title = "TG-прокси"
        else:
            title = f"TG-прокси · {start + 1}–{start + len(chunk)} из {len(proxies)}"
        messages.append({
            "chat_id": None,
            "text": f"<b>{title}</b>\n\n" + "\n".join(chunk),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        })
    return messages


def main() -> int:
    ap = argparse.ArgumentParser(description="Отправка сводки в Telegram.")
    ap.add_argument("--dist", default="dist")
    ap.add_argument("--compare", default=None, help="meta.json прошлой сборки для проверки изменений")
    ap.add_argument("--force", action="store_true", help="отправить даже без изменений")
    ap.add_argument("--discover", action="store_true", help="показать chat_id из getUpdates")
    ap.add_argument("--dry-run", action="store_true", help="только напечатать сообщения")
    args = ap.parse_args()

    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    url = os.getenv("SUB_PUBLIC_URL", DEFAULT_URL).strip() or DEFAULT_URL

    if args.discover:
        if not token:
            print("TELEGRAM_BOT_TOKEN не задан.", file=sys.stderr)
            return 2
        return discover(token)

    dist = Path(args.dist)
    meta_path = dist / "meta.json"
    if not meta_path.exists():
        print(f"Нет {meta_path} — сначала запусти merge.py", file=sys.stderr)
        return 2
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    proxies_path = dist / "tg-proxies.txt"
    proxies = []
    if proxies_path.exists():
        proxies = [line.strip() for line in proxies_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    if args.compare and not args.force:
        previous = Path(args.compare)
        if previous.exists():
            try:
                old = json.loads(previous.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                old = {}
            if old.get("fingerprint") and old.get("fingerprint") == meta.get("fingerprint"):
                print("Изменений нет — отправка пропущена.")
                return 0

    messages = build_messages(meta, proxies, url)

    if args.dry_run:
        for message in messages:
            print("-----")
            print(message.get("text", "")[:1500])
        print(f"\nСообщений: {len(messages)}")
        return 0

    if not token or not chat_id:
        print("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID не заданы — пропуск.")
        return 0

    sent = 0
    for message in messages:
        message["chat_id"] = chat_id
        try:
            call(token, "sendMessage", message)
            sent += 1
        except Exception as exc:  # noqa: BLE001
            print(f"Ошибка отправки: {exc}", file=sys.stderr)
            return 1
    print(f"Отправлено сообщений: {sent}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
