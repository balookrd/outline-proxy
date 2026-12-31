# Golden corpus

[English](README.md)

Побайтовый снимок артефактов, которые генератор на Python (`generate_keys.py`)
выдаёт на синтетическом `config.toml` из этого каталога. Все креды фейковые.

Генерация access-key раньше жила в бинаре `outline-server`; теперь она удалена,
и эталон снят с Python-генератора. Он больше не доказательство
эквивалентности Rust↔Python, а regression-anchor самого Python-генератора:
тесты собирают артефакты питоном и сверяют с этим каталогом побайтово. Эталон —
источник истины, код — нет. Если golden-тест упал, неправ Python (либо это
осознанная смена формата — тогда diff эталона обязан быть в том же коммите, что
и правка генератора).

## Что покрывает конфиг

Пользователи — чистые креды (`id`, `password`, `vless_id`, `method`), без
собственных путей. Носители задаёт глобальный список `[[endpoint]]` со строками
`{path, kind, padded}`: юзер с `password` работает на каждом SS-эндпоинте, юзер
с `vless_id` — на каждом VLESS-эндпоинте. Паддинг стал атрибутом эндпоинта
(`padded = true`), а не отдельным списком `[padding] paths`.

Набор эндпоинтов в синтетическом конфиге:

| Path | Kind | Зачем |
|---|---|---|
| `/GLOBAL/ssx` | `xhttp_ss` | комбинированный SS-носитель, `padded` |
| `/GLOBAL/xhttp` | `xhttp_vless` | VLESS-носитель, `padded` |
| `/GLOBAL/xhttp-plain` | `xhttp_vless` | плоский VLESS-носитель — по нему строится Xray-подписка `.json` |

Комбинированные SS-эндпоинты и первые VLESS-эндпоинты помечены
`padded = true`, поэтому в каждом `<user>.toml` клиентский
`[padding] enabled = true`, а цепочка носителей держится одного класса паддинга:
плоский `/GLOBAL/xhttp-plain` из неё отбрасывается, и
генератор пишет об этом строку `warning:` в отчёт. Xray паддинг не умеет,
поэтому `.json` строится только по плоским VLESS-эндпоинтам.

`[server.h3] listen` задан, поэтому ссылки получают ALPN с `h3`.
`[access_keys] url_base` задан явно (`https://keys.example.com/SECRET`).

5 включённых юзеров (`disabled` не попадает никуда, `needs sanitising/1`
превращается в `needs_sanitising_1`):

| Юзер | Зачем |
|---|---|
| `ss-only` | только `password` — VLESS-артефактов (`.json`) быть не должно |
| `vless-only` | только `vless_id` — нет `ss://` |
| `both` | обе половины — все три файла |
| `own-method` | per-user `method` бьёт `[shadowsocks].method` |
| `disabled` | `enabled = false` исключает юзера целиком |
| `needs sanitising/1` | санитизация имени файла |

Юзер `own-paths` из прежнего конфига убран: per-user путей больше нет — носители
заданы глобально в `[[endpoint]]`, — и покрывать такой кейс нечем.

## Раскладка

- `expected/` — полный вывод генератора (то, что он пишет в `--out-dir`): до
  трёх файлов на юзера — `<user>.json`
  (Xray-подписка, балансируется по cloud-узлам), `<user>.toml` (конфиг
  outline-client для Android) и `<user>.txt` (все ссылки, по одной на строку).
  Файл не пишется, если у юзера нет соответствующей половины: у `ss-only` нет
  `.json`. Весь набор сверяется побайтово в
  `test_generate_keys.py::GoldenCorpusTest`, а по типам файлов — в
  `test_xray_json.py` (`.json`),
  `test_ws_toml.py` (`.toml`) и `test_artifacts.py` (`.txt`).
- `expected-ws/` — `both.toml` и `ss-only.toml`, побайтовые копии тех же файлов
  из `expected/`. Служат фикстурой для `test_ws_toml.py::FixtureTest`, а
  `both.toml` вдобавок грузится настоящим загрузчиком конфига `outline-client` в
  `generated_android_config_fixture_loads`
  (`bins/outline-client/src/config/tests/mod.rs`): его схема
  `deny_unknown_fields` ловит дрейф формата, из-за которого один лишний ключ
  ронял бы бинарь на старте.
- `expected-users.txt` — отчёт генератора со stdout (блок на юзера). Никакой
  тест его не читает — это справка; пути в нём относительны корня репозитория и
  зависят от каталога, из которого снимали. Раз тест его не сверяет, после
  изменения отчёта генератора пересоберите его командой из раздела ниже.

WS-эндпоинты, `file_extension`, Outline App `.conf` и `ssconf://` из корпуса
удалены. Снимки `.toml`/`.json` при этом не меняются: эти форматы уже использовали
только XHTTP/OWF. Историческое имя `expected-ws` сохраняется для App Config.

## Пересъёмка эталона

Из корня репозитория:

```bash
python3 -B access-keys/generate_keys.py \
  --config access-keys/golden/config.toml \
  --out-dir access-keys/golden/expected \
  --prune \
  > access-keys/golden/expected-users.txt

mkdir -p access-keys/golden/expected-ws
cp access-keys/golden/expected/both.toml \
   access-keys/golden/expected/ss-only.toml \
   access-keys/golden/expected-ws/
```

Вне узла генератор пишет в stderr предупреждение, что не смог выставить группу
`www-data` (на macOS её нет); в stdout-отчёт, то есть в `expected-users.txt`,
оно не попадает и на результат не влияет. После перегенерации из корня
репозитория прогоните:

```bash
python3 -B -m unittest discover -s access-keys -p "test_*.py"
```
