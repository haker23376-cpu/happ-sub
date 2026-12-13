#!/usr/bin/env python3
"""
Проверка подписки из России — на этом ПК, где реально сидит пользователь.

GitHub Actions собирает кандидатов со всего Telegram и кладёт их в docs/candidates/.
Здесь каждый конфиг проверяется настоящим подключением через xray с российской сети,
и в docs/ (то, что видит Happ) попадают только те, что реально открываются.

Запуск (обычно по расписанию):
    python scripts/verify_local.py            # проверить и запушить
    python scripts/verify_local.py --no-push  # только посмотреть
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_xray  # noqa: E402
import merge  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
UDP_ONLY = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg", "juicity", "anytls", "ssr"}


def log(message: str) -> None:
    print(f"{datetime.now():%H:%M:%S} {message}", flush=True)


def git(*args: str, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check
    )


def tcp_ok(link: str, timeout: float) -> bool:
    host, port = merge.host_port(link)
    if not host or not port:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description="Проверка подписки из России на локальном ПК.")
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--candidates", default="docs/candidates")
    ap.add_argument("--out", default="docs")
    ap.add_argument("--bin", default="bin")
    ap.add_argument("--jobs-tcp", type=int, default=32)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--retries", type=int, default=1)
    ap.add_argument("--tcp-timeout", type=float, default=3.5)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--no-push", action="store_true")
    ap.add_argument("--no-pull", action="store_true")
    args = ap.parse_args()

    repo = Path(args.repo)
    cand = repo / args.candidates
    out = repo / args.out
    out.mkdir(parents=True, exist_ok=True)

    if not args.no_pull:
        res = git("pull", "--rebase", "--autostash", "--quiet", "origin", "main")
        if res.returncode != 0:
            log(f"git pull: {res.stderr.strip()[:200]}")

    plain_path = cand / "sub-plain.txt"
    if not plain_path.exists():
        log(f"нет {plain_path} — сначала должен отработать GitHub Actions")
        return 2

    links = [l.strip() for l in plain_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    try:
        meta = json.loads((cand / "meta.json").read_text(encoding="utf-8"))
    except Exception:
        meta = {}
    if args.limit:
        links = links[: args.limit]
    log(f"кандидатов: {len(links)}")

    # 1. быстрый отсев по TCP прямо из российской сети
    tcp_targets = [l for l in links if l.split("://", 1)[0].lower() not in UDP_ONLY]
    others = [l for l in links if l.split("://", 1)[0].lower() in UDP_ONLY]
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=max(1, args.jobs_tcp)) as pool:
        flags = list(pool.map(lambda l: tcp_ok(l, args.tcp_timeout), tcp_targets))
    reachable = [l for l, ok in zip(tcp_targets, flags) if ok]
    log(f"TCP открыт у {len(reachable)}/{len(tcp_targets)} ({time.time() - t0:.0f} c)")

    # 2. реальное подключение через xray
    xray = check_xray.ensure_xray(repo / args.bin)
    verified: list[tuple[str, float]] = []
    checked = 0
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {}
        for link in reachable:
            outbound = check_xray.parse_link(link)
            if outbound is None:
                continue
            futures[pool.submit(check_xray.check_one, str(xray), outbound, args.timeout, args.retries)] = link
        for future, link in futures.items():
            ok, latency = future.result()
            checked += 1
            if ok:
                verified.append((link, latency))
            if checked % 20 == 0:
                log(f"  проверено {checked}, рабочих {len(verified)}")

    verified.sort(key=lambda item: item[1])
    log(f"рабочих через xray: {len(verified)} (проверено {checked})")

    kept = [link for link, _ in verified]
    if len(kept) < 3 and others:
        kept += others  # xray не умеет hysteria2/tuic — добавляем, если иначе совсем пусто
        log(f"мало рабочих — добавил {len(others)} непроверяемых")

    if not kept:
        log("ни одного рабочего — оставляю прежний список")
        return 0

    # 3. публикуем
    plain = "\n".join(kept) + "\n"
    (out / "sub-plain.txt").write_text(plain, encoding="utf-8")
    (out / "sub.txt").write_text(base64.b64encode(plain.encode("utf-8")).decode() + "\n", encoding="utf-8")
    proxies_src = cand / "tg-proxies.txt"
    proxies = proxies_src.read_text(encoding="utf-8") if proxies_src.exists() else ""
    (out / "tg-proxies.txt").write_text(proxies, encoding="utf-8")

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    meta.update({
        "output": len(kept),
        "alive": len(verified),
        "tg_proxies": len([p for p in proxies.splitlines() if p.strip()]),
        "vantage": "RU-PC",
        "verified_at": now,
        "ru_checked": checked,
        "ru_dead": len(reachable) - len(verified),
        "median_ms": int(verified[len(verified) // 2][1] * 1000) if verified else None,
        "fingerprint": hashlib.sha256((plain + "\n##\n" + proxies).encode("utf-8")).hexdigest()[:16],
    })
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"опубликовано {len(kept)} конфигов из {len(links)}")

    if args.no_push:
        return 0

    git("add", "docs")
    if git("diff", "--cached", "--quiet").returncode == 0:
        log("изменений нет")
        return 0
    git("commit", "-m", "chore: ru-verified subscription")
    for _ in range(3):
        git("pull", "--rebase", "--autostash", "--quiet", "origin", "main")
        push = git("push", "--quiet")
        if push.returncode == 0:
            log("запушено")
            return 0
        time.sleep(5)
    log(f"push не удался: {git('status', '-sb').stdout.strip()[:200]}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
