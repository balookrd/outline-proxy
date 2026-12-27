# Docker Smoke & Compatibility Stand

> **Русская версия:** [`README.ru.md`](README.ru.md)

Lightweight local Docker stand for end-to-end verification of `outline-server` and `outline-client` `musl` release binaries (including optional cross-version compatibility checks against previously released Docker images).

## Quick start

Run the full build + smoke suite (SS2022 and VLESS over `xhttp_h1`, with `padding` and `cover` enabled; TCP + UDP echo and `/metrics` checks) and clean up containers automatically:

```bash
./scripts/docker-stand/stand.sh test
```

## Cross-version compatibility matrix

Pass previously released images via flags or environment variables (`OLD_SERVER_IMAGE`, `OLD_CLIENT_IMAGE`):

```bash
./scripts/docker-stand/stand.sh test \
  --old-server registry.fleet.example/outline-server:26.11.3-c52ac2b5 \
  --old-client registry.fleet.example/outline-client:26.11.3-c52ac2b5
```

## Manual inspection

```bash
./scripts/docker-stand/stand.sh build
./scripts/docker-stand/stand.sh up --mode ss-xhttp
./scripts/docker-stand/stand.sh smoke manual
./scripts/docker-stand/stand.sh logs
./scripts/docker-stand/stand.sh down
```

After finishing, run `cargo clean` if you want to reclaim `target/` disk space.
