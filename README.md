<div align="center">

# happ-sub

**Одна подписка вместо десяти.**

Собирает конфиги из всех твоих источников в один base64-файл,
который Happ обновляет сам.

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)
[![Update](https://github.com/haker23376-cpu/happ-sub/actions/workflows/update.yml/badge.svg)](https://github.com/haker23376-cpu/happ-sub/actions/workflows/update.yml)

</div>

---

## Зачем

У тебя пять каналов в Telegram и три чужие подписки. В Happ хочется одну ссылку,
которая всегда свежая. Этот репозиторий делает ровно это:

- тянет все источники из `sources.txt`;
- раскодирует base64, вытаскивает `vless://`, `vmess://`, `trojan://`, `ss://`,
  `hysteria2://`, `tuic://` и остальные;
- выбрасывает дубли по `протокол + сервер + порт + id`;
- по желанию проверяет TCP-доступность серверов;
- отдаёт результат через GitHub Pages;
- обновляет себя по расписанию через GitHub Actions.

## Схема

```mermaid
flowchart LR
    TG["Telegram-каналы"] -->|telegram_import.py| IMP["imported.txt"]
    S1["Подписка 1"] --> M
    S2["Подписка 2"] --> M
    IMP --> M["merge.py"]
    M --> D["dist/sub.txt"]
    D --> P["GitHub Pages"]
    P --> H["Happ"]
    G["GitHub Actions · cron 4h"] -.-> M
```

## Быстрый старт

1. **Создай репозиторий** и залей эти файлы (публичный — тогда Pages бесплатный).
2. **Заполни `sources.txt`** — по одной ссылке на строку. Публичный канал Telegram
   подключается одной строкой: `tg:channel_name`.
3. **Включи Actions**: вкладка *Actions* → *I understand my workflows, go ahead and enable them*.
4. **Включи Pages**: *Settings → Pages → Source: Deploy from a branch → main → `/docs`*.
5. Через минуту открой `https://haker23376-cpu.github.io/happ-sub/` — там будет ссылка на подписку.

## Подписка в Happ

```
https://haker23376-cpu.github.io/happ-sub/sub.txt
```

Happ → **Подписки** → **+** → **Добавить по ссылке** → вставить → сохранить.
Дальше Happ сам подтягивает обновления.

## Импорт из Telegram

Если конфиги лежат в каналах, а не в готовых подписках:

```powershell
pip install -r scripts/requirements.txt

$env:TG_API_ID   = "123456"      # https://my.telegram.org -> API development tools
$env:TG_API_HASH = "abcdef..."

python scripts/telegram_import.py --chats @channel1 @channel2 --limit 1000 --check-subs
```

Скрипт логинится **под твоим аккаунтом** (номер и код вводишь ты, в терминале),
читает указанные каналы и пишет:

| Файл | Что внутри |
|---|---|
| `imported.txt` | все найденные конфиги |
| `sources.auto.txt` | http(s)-ссылки, которые оказались рабочими подписками |
| `tg-proxies-imported.txt` | ссылки MTProto-прокси |

Чтобы они попали в сборку, добавь в `sources.txt`:

```
file:imported.txt
```

## Канал Telegram без логина

Публичный канал подключается одной строкой — аккаунт и API не нужны:

```
tg:vekblove0
```

Сборщик читает веб-превью `https://t.me/s/vekblove0`, вытаскивает конфиги и
MTProto-прокси из последних сообщений. `--tg-pages N` задаёт, сколько страниц
листать (1 страница ≈ 20 сообщений).

## Доставка в Telegram

Каждая сборка присылает сводку и TG-прокси прямо в чат через Bot API. Бесплатно,
без userbot и без твоего аккаунта.

1. `@BotFather` → `/newbot` → имя → получи токен.
2. Напиши своему боту любое сообщение (иначе он не видит чат).
3. Узнай `chat_id`:

```powershell
$env:TELEGRAM_BOT_TOKEN = "123456:AA..."
python scripts/notify.py --discover
```

4. Положи токен и id в секреты репозитория:

```powershell
gh secret set TELEGRAM_BOT_TOKEN
gh secret set TELEGRAM_CHAT_ID
```

С этого момента шаг `Notify Telegram` в workflow отправляет:

- сообщение с числом конфигов, ссылкой на подписку и кнопками;
- TG-прокси пачками по 15 — каждую ссылку можно нажать и добавить прокси.

Отправка идёт только когда набор конфигов реально изменился (сравнение по
`fingerprint` в `meta.json`). Проверить содержимое без отправки:

```powershell
python scripts/notify.py --dist dist --dry-run
```

## Локальный запуск

```bash
python scripts/merge.py --sources sources.txt --out dist
python scripts/merge.py --sources sources.txt --out dist --check --drop-dead
```

Флаги:

| Флаг | Смысл |
|---|---|
| `--check` | TCP-проверка серверов (UDP-протоколы пропускаются) |
| `--drop-dead` | выкинуть недоступные из результата |
| `--jobs N` | потоков для проверки (по умолчанию 32) |
| `--timeout N` | таймаут загрузки источника |
| `--tg-pages N` | сколько страниц веб-превью Telegram листать |

Результат в `dist/`:

```
dist/
├── sub.txt          # base64 — это и есть ссылка для Happ
├── sub-plain.txt    # тот же список обычным текстом
├── tg-proxies.txt   # MTProto-прокси Telegram
└── meta.json        # статистика по источникам (её читает страница)
```

## Структура

```
.
├── .github/workflows/update.yml   # cron + коммит результата
├── docs/
│   ├── index.html                 # страница со ссылкой и статистикой
│   ├── sub.txt                    # генерируется экшеном
│   ├── sub-plain.txt
│   ├── tg-proxies.txt
│   └── meta.json
├── scripts/
│   ├── merge.py                   # сборщик
│   ├── notify.py                  # отправка в Telegram
│   ├── telegram_import.py         # импорт из TG
│   └── requirements.txt
└── sources.txt                    # твои источники
```

## FAQ

**Почему ссылка публичная?**
GitHub Pages на бесплатном тарифе работает только из публичного репозитория.
Конфиги всё равно взяты из открытых источников — но помни, что любой, кто знает
URL, может ими пользоваться. Если это критично — хости результат на своём сервере.

**Конфиги не появились.**
Открой *Actions → Update subscription → последний запуск*. Там видно, какой
источник упал и почему.

**Добавил источник, а он `fail`.**
Часто источник отдаёт HTML вместо подписки (капча, редирект на страницу входа).
Проверь ссылку в браузере — она должна отдавать текст/base64.

**Сколько живут конфиги?**
По-разному: от часов до месяцев. Поэтому сборка идёт по расписанию.
Включи `--check --drop-dead`, если хочешь только отвечающие серверы.

**Можно ли приватно?**
Да: GitHub Pro/Team разрешает Pages из приватного репозитория. Либо запускай
`merge.py` локально и поднимай `dist/` любым статическим сервером.

---

<div align="center"><sub>Собрано для личного использования. Конфиги — чужие, доверяй источнику.</sub></div>
