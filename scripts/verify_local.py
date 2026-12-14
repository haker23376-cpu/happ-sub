#!/usr/bin/env python3
"""
Проверка подписки из России — на этом ПК, где реально сидит пользователь.

GitHub Actions собирает кандидатов из Telegram и подписок и отдаёт их артефактом.
Здесь каждый конфиг проверяется настоящим подключением через xray с российской
сети, и в docs/ (то, что видит Happ) попадают только реально работающие.

Работа идёт по кругу, чтобы прогон не тянулся часами:
  * найденные рабочие перепроверяются каждый запуск;
  * плюс очередная порция новых кандидатов (--new-limit);
  * позиция в очереди хранится в state/verify_state.json (не коммитится).

Запуск:
    python scripts/verify_local.py              # проверить и запушить
    python scripts/verify_local.py --no-push    # только посмотреть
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
STATE = "state/verify_state.json"
LOCK = "state/verify.lock"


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


def host_key(link: str) -> str:
    host, port = merge.host_port(link)
    return f"{host}:{port}" if host and port else ""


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


def tcp_filter(links: list[str], args) -> list[str]:
    """Быстрый отсев: оставляем только те, у кого вообще открыт TCP-порт."""
    tcp_targets = [l for l in links if l.split("://", 1)[0].lower() not in UDP_ONLY]

    def reachable_flag(link: str) -> bool:
        host, port = merge.host_port(link)
        if not host or not port:
            return True  # не разобрали адрес — пусть решает xray
        return tcp_open(link, args.tcp_timeout)

    with ThreadPoolExecutor(max_workers=max(1, args.jobs_tcp)) as pool:
        flags = list(pool.map(reachable_flag, tcp_targets))
    return [l for l, ok in zip(tcp_targets, flags) if ok]


def probe_links(links: list[str], xray: str, args, retries: int | None = None,
                timeout: float | None = None) -> tuple[dict[str, float], int]:
    """Реальное подключение через xray. Возвращает ({ссылка: задержка}, сколько проверено)."""
    if not links:
        return {}, 0
    tries = args.retries if retries is None else retries
    wait = args.timeout if timeout is None else timeout
    found: dict[str, float] = {}
    checked = 0
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {}
        for link in links:
            outbound = check_xray.parse_link(link)
            if outbound is None:
                continue
            futures[pool.submit(check_xray.check_one, xray, outbound, wait, tries)] = link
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


def probe_all(links: list[str], xray: str, args, retries: int | None = None,
              timeout: float | None = None) -> tuple[dict[str, float], int]:
    """TCP-отсев, потом реальное подключение."""
    if not links:
        return {}, 0
    reachable = tcp_filter(links, args)
    log(f"  TCP отвечает у {len(reachable)}/{len(links)}")
    return probe_links(reachable, xray, args, retries=retries, timeout=timeout)


def find_gh() -> str | None:
    found = shutil.which("gh")
    if found:
        return found
    for candidate in (r"C:\Program Files\GitHub CLI\gh.exe", r"C:\Program Files (x86)\GitHub CLI\gh.exe"):
        if Path(candidate).exists():
            return candidate
    return None


def fetch_candidates(repo: Path, source: str) -> Path | None:
    """Берёт список кандидатов: из папки или из артефакта последнего запуска Actions."""
    if source != "auto":
        path = repo / source
        return path if (path / "sub-plain.txt").exists() else None

    gh = find_gh()
    if gh:
        target = repo / "state" / "candidates"
        listed = subprocess.run(
            [gh, "run", "list", "--workflow", "update.yml", "--limit", "10",
             "--json", "databaseId,conclusion",
             "--jq", '[.[] | select(.conclusion == "success")][0].databaseId'],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        run_id = (listed.stdout or "").strip()
        if listed.returncode == 0 and run_id:
            tmp = repo / "state" / "candidates.tmp"
            shutil.rmtree(tmp, ignore_errors=True)
            got = subprocess.run(
                [gh, "run", "download", run_id, "--name", "candidates", "--dir", str(tmp)],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
            )
            if got.returncode == 0 and (tmp / "sub-plain.txt").exists():
                target.mkdir(parents=True, exist_ok=True)
                for item in tmp.iterdir():
                    if item.is_file():
                        shutil.copy2(item, target / item.name)
                shutil.rmtree(tmp, ignore_errors=True)
                log(f"кандидаты из артефакта запуска {run_id}")
                return target
            shutil.rmtree(tmp, ignore_errors=True)
            log(f"gh run download: {(got.stderr or '').strip()[:120]}")

    for fallback in (str(Path("state") / "candidates"), "docs", "dist"):
        path = repo / fallback
        if (path / "sub-plain.txt").exists():
            log(f"кандидаты из {fallback}")
            return path
    return None


def run(args) -> int:
    repo = Path(args.repo)
    out = repo / args.out
    out.mkdir(parents=True, exist_ok=True)

    if not args.no_pull:
        res = git(repo, "pull", "--rebase", "--autostash", "--quiet", "origin", "main")
        if res.returncode != 0:
            log(f"git pull: {res.stderr.strip()[:200]}")

    cand = fetch_candidates(repo, args.candidates)
    if cand is None:
        log("нет списка кандидатов — сначала должен отработать GitHub Actions")
        return 2

    links = [l.strip() for l in (cand / "sub-plain.txt").read_text(encoding="utf-8").splitlines() if l.strip()]
    try:
        meta = json.loads((cand / "meta.json").read_text(encoding="utf-8"))
    except Exception:
        meta = {}
    log(f"кандидатов от CI: {len(links)}")

    xray = check_xray.ensure_xray(repo / args.bin)
    state_path = repo / STATE
    state = load_state(state_path)
    known: dict = state.get("known", {})
    link_set = set(links)

    # 1. перепроверяем тех, кто работал в прошлый раз
    known_links = [l for l in known if l in link_set]
    log(f"перепроверяю известных рабочих: {len(known_links)}")
    verified, checked = probe_all(known_links, str(xray), args, timeout=max(8.0, args.timeout))

    # 2. добираем новую порцию из очереди
    now_ts = time.time()
    horizon = args.dead_hours * 3600
    dead: dict = state.get("dead", {})
    dead = {link: ts for link, ts in dead.items() if link in link_set and now_ts - float(ts) < horizon}
    dead_hosts: dict = state.get("dead_hosts", {})
    host_horizon = args.dead_host_hours * 3600
    dead_hosts = {key: ts for key, ts in dead_hosts.items() if now_ts - float(ts) < host_horizon}
    fresh = [
        l for l in links
        if l not in known and l not in dead and host_key(l) not in dead_hosts
    ]
    # 2а. свежие конфиги из Telegram — они самые живые, их проверяем первыми
    tg_candidates: list[str] = []
    tg_path = cand / "tg-fresh.txt"
    if tg_path.exists():
        for line in tg_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and line not in known and line not in dead and host_key(line) not in dead_hosts:
                tg_candidates.append(line)
    tg_alive = set(tcp_filter(tg_candidates, args)) if tg_candidates else set()
    tg_probe = [l for l in tg_candidates if l in tg_alive][: args.new_limit]
    tg_dead = [l for l in tg_candidates if l not in tg_alive]
    if tg_candidates:
        log(f"свежих из Telegram: {len(tg_candidates)}, TCP живы {len(tg_alive)}, проверяю {len(tg_probe)}")

    # 2б. добираем из общей очереди
    batch = tg_probe
    dead_mark: list[str] = []
    if fresh and len(batch) < args.new_limit:
        offset = int(state.get("offset", 0)) % len(fresh)
        # Окно намеренно больше, чем успеваем проверить: три четверти адресов
        # отсеиваются дешёвым TCP-тестом, и окно из new-limit штук дало бы
        # втрое меньше реальных проверок.
        window = fresh[offset : offset + max(args.new_limit, args.window)]
        log(f"новых кандидатов: {len(fresh)}, окно {len(window)} (с позиции {offset})")
        reachable = tcp_filter(window, args)
        log(f"  TCP отвечает у {len(reachable)}/{len(window)}")
        need = args.new_limit - len(batch)
        batch = batch + reachable[:need]
        skipped = set(reachable[need:])
        dead_mark = [l for l in window if l not in skipped]
        state["offset"] = (offset + len(window)) % len(fresh)
    elif fresh:
        log(f"новых кандидатов: {len(fresh)}, очередь пропущена — уже набрали из Telegram")

    found, done = probe_links(batch, str(xray), args, retries=max(1, args.retries - 1))
    verified.update(found)
    checked += done
    for link in dead_mark + tg_dead + tg_probe:
        if link in found:
            continue
        dead[link] = now_ts
        key = host_key(link)
        if key:
            dead_hosts[key] = now_ts
    state["dead"] = dead
    state["dead_hosts"] = dead_hosts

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
    proxies_src = cand / "tg-proxies.txt"
    proxies = proxies_src.read_text(encoding="utf-8") if proxies_src.exists() else ""
    (out / "tg-proxies.txt").write_text(proxies, encoding="utf-8")

    latencies = sorted(verified.values())
    meta.update({
        "output": len(kept),
        "alive": len(kept),
        "tg_proxies": len([p for p in proxies.splitlines() if p.strip()]),
        "vantage": "RU-PC",
        "verified_at": now,
        "ru_checked": checked,
        "ru_dead": checked - len(kept),
        "median_ms": int(latencies[len(latencies) // 2] * 1000) if latencies else None,
        "fingerprint": hashlib.sha256((plain + "\n##\n" + proxies).encode("utf-8")).hexdigest()[:16],
    })
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"опубликовано {len(kept)} рабочих (проверено за прогон: {checked})")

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
    log("push не удался (повторю в следующий прогон)")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Проверка подписки из России на локальном ПК.")
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--candidates", default="auto", help="auto = артефакт Actions, либо папка")
    ap.add_argument("--out", default="docs")
    ap.add_argument("--bin", default="bin")
    ap.add_argument("--jobs-tcp", type=int, default=200)
    ap.add_argument("--jobs", type=int, default=36)
    ap.add_argument("--timeout", type=float, default=5)
    ap.add_argument("--tcp-timeout", type=float, default=2.0)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--new-limit", type=int, default=1200, help="сколько новых кандидатов реально проверять за прогон")
    ap.add_argument("--window", type=int, default=5000, help="сколько кандидатов брать в окно под TCP-отсев")
    ap.add_argument("--dead-hours", type=float, default=12, help="сколько часов не перепроверять мёртвую ссылку")
    ap.add_argument("--dead-host-hours", type=float, default=2, help="сколько часов не трогать мёртвый хост")
    ap.add_argument("--lock-minutes", type=int, default=18, help="не запускаться, если прошлый прогон ещё идёт")
    ap.add_argument("--no-push", action="store_true")
    ap.add_argument("--no-pull", action="store_true")
    args = ap.parse_args()

    repo = Path(args.repo)
    lock = repo / LOCK
    lock.parent.mkdir(parents=True, exist_ok=True)
    if lock.exists() and (time.time() - lock.stat().st_mtime) < args.lock_minutes * 60:
        log("прошлый прогон ещё идёт — пропускаю")
        return 0
    lock.write_text(str(time.time()), encoding="utf-8")
    try:
        return run(args)
    finally:
        lock.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
