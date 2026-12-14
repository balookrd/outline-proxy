# `access-keys` — генератор клиентских подписок и ключей

Набор Python-скриптов для генерации клиентских конфигураций и ссылок подписки для каждого пользователя на основе TOML-конфигурации `outline-server`.

[English version](README.md)

## Обзор

`generate_keys.py` читает конфигурацию сервера (`[access_keys]`, `[[endpoint]]`, `[[users]]`, `[session_resumption]`, `[cluster]`) и создаёт артефакты для каждого активного (не отключённого) пользователя:

- `<user>.toml` — полная конфигурация `outline-client` (цепочка аплинков по входным узлам, fallbacks, `shared_resume`, padding носителей и основной OWF-носитель, если включён).
- `<user>.txt` — построчный список share-ссылок (`owf://`, `vless://`, `ss://`).
- `<user>.json` — Xray-JSON подписка (`network = "xhttp"`, без `serverName` для IP-литералов, IPv6 в квадратных скобках в `xhttpSettings.host`, уникальные теги с портом при коллизии хостов).
- `<user>.conf` — классический Shadowsocks JSON (`ssconf://`), если настроены обычные SS-эндпоинты.

## Использование

```bash
python3 access-keys/generate_keys.py --config /path/to/server.toml --out /path/to/out
# Вывести URL подписок в JSON для одного пользователя:
python3 access-keys/generate_keys.py --config /path/to/server.toml --user alice --links-json
```

Переменные окружения:
- `OUTLINE_FLEET_NODES` — список входных узлов `host[:port]` через запятую (по умолчанию: `cloud1.example.com,cloud2.example.com`).

## Тесты

```bash
python3 -m unittest discover -s access-keys
```
