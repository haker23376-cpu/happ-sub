#!/usr/bin/env python3
"""
Проверка подписки на серверах GitHub Actions.

GitHub Actions собирает кандидатов (scripts/merge.py), затем этот скрипт
проверяет их настоящим подключением через xray и публикует в docs/ только те,
что реально отвечают. Домашний ПК не участвует.

Работа идёт по кругу, чтобы один запуск не тянулся часами:
  * найденные рабочие перепроверяются каждый запуск;
  * свежие конфиги из Telegram проверяются первыми;
  * плюс очередная порция новых кандидатов из общей очереди (--new-limit);
  * позиция очереди хранится в data/state.json (коммитится в репозиторий).

Запуск:
    python scripts/verify_ci.py --dist dist --out docs
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_xray  # noqa: E402
import merge  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
UDP_ONLY = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg", "juicity", "anytls", "ssr"}
STATE = "data/state.json"


def log(message: str) -> None:
    print(f"{datetime.now():%H:%M:%S} {message}", flush=True)


def tcp_open(link: str, timeout: float) -> bool:
    host, port = merge.host_port(link)
    if not host or not port:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def tcp_filter(links: list[str], args) -> list[str]:
    """Быстрый отсев: оставляем только те, у кого вообще открыт TCP-порт."""
    targets = [l for l in links if l.split("://", 1)[0].lower() not in UDP_ONLY]

    def flag(link: str) -> bool:
        host, port = merge.host_port(link)
        if not host or not port:
            return True  # не разобрали адрес — пусть решает xray
        return tcp_open(link, args.tcp_timeout)

    with ThreadPoolExecutor(max_workers=max(1, args.jobs_tcp)) as pool:
        flags = list(pool.map(flag, targets))
    return [l for l, ok in zip(targets, flags) if ok]


def probe_links(links: list[str], xray: str, args, retries: int = 1,
                timeout: float | None = None,
                deadline: float | None = None) -> tuple[dict[str, float], int]:
    """Реальное подключение через xray. Возвращает ({ссылка: задержка}, сколько проверено)."""
    if not links:
        return {}, 0
    wait = args.timeout if timeout is None else timeout
    parsed = []
    for link in links:
        outbound = check_xray.parse_link(link)
        if outbound is not None:
            parsed.append((link, outbound))
    if not parsed:
        return {}, 0

    found: dict[str, float] = {}
    checked = 0
    pool = ThreadPoolExecutor(max_workers=max(1, args.jobs))
    try:
        futures = {
            pool.submit(check_xray.check_one, xray, outbound, wait, retries): link
            for link, outbound in parsed
        }
        for future in as_completed(futures):
            if deadline is not None and time.time() > deadline:
                log(f"  время вышло — остановился на {checked} из {len(parsed)}")
                break
            link = futures[future]
            try:
                ok, latency = future.result()
            except Exception:
                ok, latency = False, 0.0
            checked += 1
            if ok:
                found[link] = latency
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    log(f"  подключение работает у {len(found)} (проверено {checked})")
    return found, checked


def load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "known" in data:
            return data
    except Exception:
        pass
    return {"known": {}, "offset": 0}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [l.strip() for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def run(args) -> int:
    dist = Path(args.dist)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    links = read_lines(dist / "sub-plain.txt")
    if not links:
        log("нет кандидатов — сначала должен отработать merge.py")
        return 2
    try:
        meta = json.loads((dist / "meta.json").read_text(encoding="utf-8"))
    except Exception:
        meta = {}
    log(f"кандидатов от сборки: {len(links)}")

    xray = str(check_xray.ensure_xray(Path(args.bin)))
    state_path = Path(args.state)
    state = load_state(state_path)
    known: dict = state.get("known", {})
    link_set = set(links)
    started = time.time()
    deadline = started + args.max_seconds

    # 1. перепроверяем тех, кто работал в прошлый раз
    known_links = [l for l in known if l in link_set]
    log(f"перепроверяю известных рабочих: {len(known_links)}")
    verified, checked = probe_links(
        tcp_filter(known_links, args), xray, args,
        retries=max(1, args.retries), timeout=max(8.0, args.timeout),
        deadline=min(time.time() + args.max_seconds * 0.25, deadline),
    )

    # 2а. свежие конфиги из Telegram — они самые живые, проверяем первыми
    tg_candidates = [l for l in read_lines(dist / "tg-fresh.txt") if l not in known]
    batch: list[str] = []
    if tg_candidates:
        tg_alive = tcp_filter(tg_candidates, args)
        batch = tg_alive[: args.new_limit]
        found, done = probe_links(batch, xray, args, retries=max(1, args.retries - 1),
                                  deadline=deadline)
        verified.update(found)
        checked += done
        log(f"свежих из Telegram: {len(tg_candidates)}, TCP живы {len(tg_alive)}, проверено {done}")

    # 2б. добираем из общей очереди
    fresh = [l for l in links if l not in known]
    if fresh and len(batch) < args.new_limit and time.time() < deadline:
        offset = int(state.get("offset", 0)) % len(fresh)
        window = fresh[offset : offset + max(args.new_limit, args.window)]
        log(f"новых кандидатов: {len(fresh)}, окно {len(window)} (с позиции {offset})")
        reachable = tcp_filter(window, args)
        log(f"  TCP отвечает у {len(reachable)}/{len(window)}")
        need = args.new_limit - len(batch)
        found, done = probe_links(reachable[:need], xray, args, retries=max(1, args.retries - 1),
                                  deadline=deadline)
        verified.update(found)
        checked += done
        state["offset"] = (offset + len(window)) % len(fresh)

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    state["known"] = {link: {"lat": round(lat, 2), "at": now} for link, lat in verified.items()}
    save_state(state_path, state)

    kept = [link for link, _ in sorted(verified.items(), key=lambda kv: kv[1])]
    if not kept:
        log("ни одного рабочего — оставляю прежний список")
        return 0

    plain = "\n".join(kept) + "\n"
    (out / "sub-plain.txt").write_text(plain, encoding="utf-8")
    (out / "sub.txt").write_text(base64.b64encode(plain.encode("utf-8")).decode() + "\n", encoding="utf-8")
    proxies = (dist / "tg-proxies.txt").read_text(encoding="utf-8") if (dist / "tg-proxies.txt").exists() else ""
    (out / "tg-proxies.txt").write_text(proxies, encoding="utf-8")

    latencies = sorted(verified.values())
    meta.update({
        "output": len(kept),
        "alive": len(kept),
        "tg_proxies": len([p for p in proxies.splitlines() if p.strip()]),
        "vantage": "GH-RUNNER",
        "verified_at": now,
        "checked": checked,
        "median_ms": int(latencies[len(latencies) // 2] * 1000) if latencies else None,
        "fingerprint": hashlib.sha256((plain + "\n##\n" + proxies).encode("utf-8")).hexdigest()[:16],
    })
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"опубликовано {len(kept)} рабочих (проверено за запуск: {checked}, "
        f"{time.time() - started:.0f} с)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Проверка подписки через xray на раннере GitHub.")
    ap.add_argument("--dist", default="dist", help="папка с кандидатами от merge.py")
    ap.add_argument("--out", default="docs", help="куда публиковать проверенное")
    ap.add_argument("--state", default=STATE)
    ap.add_argument("--bin", default="bin")
    ap.add_argument("--jobs-tcp", type=int, default=200)
    ap.add_argument("--jobs", type=int, default=64)
    ap.add_argument("--timeout", type=float, default=5)
    ap.add_argument("--tcp-timeout", type=float, default=2.0)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--new-limit", type=int, default=15000, help="сколько новых кандидатов реально проверять")
    ap.add_argument("--window", type=int, default=40000, help="окно под TCP-отсев")
    ap.add_argument("--max-seconds", type=int, default=1500, help="жёсткий лимит времени на проверку")
    args = ap.parse_args()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
