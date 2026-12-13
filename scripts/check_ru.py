#!/usr/bin/env python3
"""
Фильтр мёртвых серверов проверкой из России через check-host.net.

check-host.net даёт узлы в Москве (ru1, ru5) и проверяет TCP-соединение снаружи,
то есть ровно так, как до сервера достучится клиент из РФ.

Ограничение сервиса: ~7 проверок в минуту с одного IP, поэтому батчи по 7 с
паузой. Если сервис недоступен или лимит не отпустило — сервер считается
непроверенным и остаётся в подписке (лучше оставить, чем удалить живой).

Запуск:
    python scripts/check_ru.py --dist dist --budget 900
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import merge  # noqa: E402

API = "https://check-host.net"
NODES = ["ru5.node.check-host.net", "ru1.node.check-host.net"]
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) happ-sub/1.0"
BATCH = 7
WINDOW = 62
POLL_TIMEOUT = 45


def _get(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def start_check(host: str, nodes: list[str]) -> str | None:
    query = urllib.parse.urlencode(
        [("host", host)] + [("node", node) for node in nodes] + [("max_nodes", str(len(nodes)))]
    )
    for _ in range(2):
        try:
            data = _get(f"{API}/check-tcp?{query}")
        except Exception:
            time.sleep(3)
            continue
        if data.get("ok") and data.get("request_id"):
            return data["request_id"]
        if data.get("error") == "limit_exceeded":
            time.sleep(WINDOW)
            continue
        time.sleep(2)
    return None


def get_result(request_id: str):
    try:
        return _get(f"{API}/check-result/{request_id}")
    except Exception:
        return None


def classify(result) -> bool | None:
    """True — есть ответ, False — все узлы не смогли, None — ещё считается."""
    alive = False
    seen = False
    for value in (result or {}).values():
        if value is None:
            continue
        seen = True
        items = value if isinstance(value, list) else [value]
        for item in items:
            if isinstance(item, dict) and "time" in item:
                alive = True
    if alive:
        return True
    return False if seen else None


def link_key(link: str) -> str | None:
    scheme = link.split("://", 1)[0].lower()
    if scheme in merge.UDP_ONLY:
        return None  # TCP-проверка к UDP-протоколам неприменима
    host, port = merge.host_port(link)
    if not host or not port:
        return None
    return f"{host}:{port}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Проверка серверов из России.")
    ap.add_argument("--dist", default="dist")
    ap.add_argument("--budget", type=int, default=900, help="секунд на все проверки")
    ap.add_argument("--nodes", type=int, default=2, help="сколько российских узлов использовать")
    ap.add_argument("--batch", type=int, default=BATCH)
    args = ap.parse_args()

    dist = Path(args.dist)
    plain_path = dist / "sub-plain.txt"
    meta_path = dist / "meta.json"
    if not plain_path.exists() or not meta_path.exists():
        print("Нет dist/sub-plain.txt или dist/meta.json — сначала merge.py", file=sys.stderr)
        return 2

    links = [line.strip() for line in plain_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    hosts: list[str] = []
    seen: set[str] = set()
    for link in links:
        key = link_key(link)
        if key and key not in seen:
            seen.add(key)
            hosts.append(key)

    if not hosts:
        print("Проверять нечего.")
        return 0

    nodes = NODES[: max(1, args.nodes)]
    print(f"Узлы: {', '.join(nodes)}")
    print(f"Серверов к проверке: {len(hosts)}")

    results: dict[str, bool] = {}
    started = time.time()

    for offset in range(0, len(hosts), args.batch):
        if time.time() - started > args.budget:
            print("Бюджет времени исчерпан — остальные считаются непроверенными.")
            break
        batch = hosts[offset : offset + args.batch]
        batch_started = time.time()
        inflight: dict[str, str | None] = {}

        for host in batch:
            inflight[host] = start_check(host, nodes)
            time.sleep(1.0)

        deadline = time.time() + POLL_TIMEOUT
        unresolved = dict(inflight)
        while unresolved and time.time() < deadline:
            time.sleep(7)
            for host, request_id in list(unresolved.items()):
                if request_id is None:
                    results[host] = True
                    unresolved.pop(host)
                    continue
                verdict = classify(get_result(request_id))
                if verdict is not None:
                    results[host] = verdict
                    unresolved.pop(host)

        for host in unresolved:
            results[host] = True  # не успели — оставляем

        done = sum(1 for v in results.values() if v is False)
        print(f"  проверено {min(offset + args.batch, len(hosts))}/{len(hosts)}, мертвых: {done}")

        if offset + args.batch < len(hosts):
            pause = WINDOW - (time.time() - batch_started)
            if pause > 0:
                time.sleep(pause)

    dead = {host for host, alive in results.items() if alive is False}
    kept = [link for link in links if link_key(link) not in dead]
    if not kept and links:
        print("Все серверы отмечены мёртвыми — оставляю список без фильтра.")
        kept = links
        dead = set()

    plain = "\n".join(kept) + ("\n" if kept else "")
    plain_path.write_text(plain, encoding="utf-8")
    (dist / "sub.txt").write_text(
        __import__("base64").b64encode(plain.encode("utf-8")).decode() + "\n", encoding="utf-8"
    )

    proxies_path = dist / "tg-proxies.txt"
    proxies = proxies_path.read_text(encoding="utf-8") if proxies_path.exists() else ""

    meta["output"] = len(kept)
    meta["alive"] = len(kept)
    meta["ru_checked"] = len(results)
    meta["ru_dead"] = len(dead)
    meta["fingerprint"] = hashlib.sha256(
        (plain + "\n##\n" + proxies).encode("utf-8")
    ).hexdigest()[:16]
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"Осталось: {len(kept)} из {len(links)} (мертвых серверов: {len(dead)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
