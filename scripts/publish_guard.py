#!/usr/bin/env python3
"""
Пускает сборку из GitHub в docs/ только если нет свежей проверки из России.

Локальный verify_local.py кладёт в docs/meta.json отметку vantage=RU-PC и
verified_at. Пока такая отметка свежая (3 часа), CI не перезаписывает список
проверенным из США — иначе в подписку вернулись бы серверы, которые в РФ не работают.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

FRESH = timedelta(hours=3)


def main() -> int:
    meta_path = Path("docs/meta.json")
    if not meta_path.exists():
        print("publish: нет docs/meta.json -> публикуем")
        return 0
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception:
        print("publish: meta.json битый -> публикуем")
        return 0

    if meta.get("vantage") != "RU-PC":
        print("publish: список не из России -> публикуем")
        return 0

    verified = meta.get("verified_at")
    try:
        moment = datetime.fromisoformat(verified.replace("Z", "+00:00"))
    except Exception:
        print("publish: нет времени проверки -> публикуем")
        return 0

    age = datetime.now(timezone.utc) - moment
    if age < FRESH:
        print(f"publish: свежая проверка из РФ ({age.total_seconds() / 60:.0f} мин) -> не трогаем")
        return 1
    print(f"publish: проверка из РФ устарела ({age.total_seconds() / 3600:.1f} ч) -> публикуем")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
