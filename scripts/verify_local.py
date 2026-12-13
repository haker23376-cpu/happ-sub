#!/usr/bin/env python3
"""
Проверка подписки из России — на этом ПК, где реально сидит пользователь.

GitHub Actions собирает кандидатов со всего Telegram и кладёт их в docs/candidates/.
Здесь каждый конфиг проверяется настоящим подключением через xray с российской сети,
и в docs/ (то, что видит Happ) попадают только те, что реально открываются.

Чтобы прогон не тянулся часами, работа идёт по кругу:
  * уже найденные рабочие перепроверяются каждый запуск (их десятки);
  * плюс очередная порция новых кандидатов (--new-limit, по умолчанию 80);
  * позиция в очереди хранится в state/verify_state.json и не коммитится.

Запуск:
    python scripts/verify_local.py              # проверить и запушить
    python scripts/verify_local.py --no-push    # только посмотреть
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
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
STATE = "state/verify_state.json"


def log(message: str) -> None:
    print(f"{datetime.now():%H:%M:%S} {message}", flush=True)


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def tcp_open(link: str, timeout: float) -> bool:
    host, port = merge.host_port(link)
    if not host or not port:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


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


def probe_all(links: list[str], xray: str, args) -> tuple[dict[str, float], int]:
    """Проверяет ссылки: сначала TCP, потом xray. Возвращает ({ссылка: задержка}, сколько проверено)."""
    if not links:
        return {}, 0
    tcp_targets = [l for l in links if l.split("://", 1)[0].lower() not in UDP_ONLY]
    with ThreadPoolExecutor(max_workers=max(1, args.jobs_tcp)) as pool:
        flags = list(pool.map(lambda l: tcp_open(l, args.tcp_timeout), tcp_targets))
    reachable = [l for l, ok in zip(tcp_targets, flags) if ok]
    log(f"  TCP отвечает у {len(reachable)}/{len(tcp_targets)}")

    found: dict[str, float] = {}
    if not reachable:
        return found, 0
    checked = 0
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {}
        for link in reachable:
            outbound = check_xray.parse_link(link)
            if outbound is None:
                continue
            futures[pool.submit(check_xray.check_one, xray, outbound, args.timeout, args.retries)] = link
        for future, link in futures.items():
            try:
                ok, latency = future.result()
            except Exception:
                ok, latency = False, 0.0
            checked += 1
            if ok:
                found[link] = latency
    log(f"  подключение работает у {len(found)}")
    return found, checked


def main() -> int:
    ap = argparse.ArgumentParser(description="Проверка подписки из России на локальном ПК.")
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--candidates", default="docs/candidates")
    ap.add_argument("--out", default="docs")
    ap.add_argument("--bin", default="bin")
    ap.add_argument("--jobs-tcp", type=int, default=40)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--tcp-timeout", type=float, default=3.5)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--new-limit", type=int, default=120, help="сколько новых кандидатов брать за прогон")
    ap.add_argument("--no-push", action="store_true")
    ap.add_argument("--no-pull", action="store_true")
    args = ap.parse_args()

    repo = Path(args.repo)
    cand = repo / args.candidates
    out = repo / args.out
    out.mkdir(parents=True, exist_ok=True)

    if not args.no_pull:
        res = git(repo, "pull", "--rebase", "--autostash", "--quiet", "origin", "main")
        if res.returncode != 0:
            log(f"git pull: {res.stderr.strip()[:200]}")

    plain_path = cand / "sub-plain.txt"
    if not plain_path.exists():
        plain_path = out / "sub-plain.txt"
    if not plain_path.exists():
        log("нет списка кандидатов — сначала должен отработать GitHub Actions")
        return 2

    links = [l.strip() for l in plain_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    try:
        meta = json.loads((cand / "meta.json").read_text(encoding="utf-8"))
    except Exception:
        meta = {}
    log(f"кандидатов от CI: {len(links)}")

    xray = check_xray.ensure_xray(repo / args.bin)
    state_path = repo / STATE
    state = load_state(state_path)
    known: dict = state.get("known", {})

    # 1. перепроверяем тех, кто работал в прошлый раз
    known_links = [l for l in known if l in links]
    log(f"перепроверяю известных рабочих: {len(known_links)}")
    verified, checked = probe_all(known_links, str(xray), args)

    # 2. добираем новую порцию из очереди
    fresh = [l for l in links if l not in known]
    if fresh:
        offset = int(state.get("offset", 0)) % len(fresh)
        batch = fresh[offset : offset + max(0, args.new_limit)]
        log(f"новых кандидатов: {len(fresh)}, беру {len(batch)} (с позиции {offset})")
        found, done = probe_all(batch, str(xray), args)
        verified.update(found)
        checked += done
        state["offset"] = (offset + len(batch)) % len(fresh)

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    state["known"] = {
        link: {"lat": round(lat, 2), "at": now}
        for link, lat in verified.items()
    }
    save_state(state_path, state)

    kept = [link for link, _ in sorted(verified.items(), key=lambda kv: kv[1])]
    if not kept:
        log("ни одного рабочего — оставляю прежний список")
        return 0

    plain = "\n".join(kept) + "\n"
    (out / "sub-plain.txt").write_text(plain, encoding="utf-8")
    (out / "sub.txt").write_text(base64.b64encode(plain.encode("utf-8")).decode() + "\n", encoding="utf-8")
    proxies_src = cand / "tg-proxies.txt"
    proxies = proxies_src.read_text(encoding="utf-8") if proxies_src.exists() else ""
    (out / "tg-proxies.txt").write_text(proxies, encoding="utf-8")

    meta.update({
        "output": len(kept),
        "alive": len(kept),
        "tg_proxies": len([p for p in proxies.splitlines() if p.strip()]),
        "vantage": "RU-PC",
        "verified_at": now,
        "ru_checked": checked,
        "ru_dead": checked - len(kept),
        "median_ms": int(sorted(verified.values())[len(verified) // 2] * 1000) if verified else None,
        "fingerprint": hashlib.sha256((plain + "\n##\n" + proxies).encode("utf-8")).hexdigest()[:16],
    })
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"опубликовано {len(kept)} рабочих из {len(links)} кандидатов")

    if args.no_push:
        return 0

    git(repo, "add", "docs")
    if git(repo, "diff", "--cached", "--quiet").returncode == 0:
        log("изменений нет")
        return 0
    git(repo, "commit", "-m", "chore: ru-verified subscription")
    for _ in range(3):
        git(repo, "pull", "--rebase", "--autostash", "--quiet", "origin", "main")
        if git(repo, "push", "--quiet").returncode == 0:
            log("запушено")
            return 0
        time.sleep(5)
    log("push не удался (проверю в следующий прогон)")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
