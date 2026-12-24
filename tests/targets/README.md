# tests/targets

Intentionally vulnerable apps used for local integration tests. Tests never target anything else.

**Never expose them.** `make test-targets` starts them where only this computer reaches them, containers included: on Linux at the address of Docker's default network (usually `172.17.0.1`), and with Docker Desktop at `127.0.0.1`. Set `TARGETS_ADDR` to use another address, and `SHOP_PORT` or `SHOP_TLS_PORT` if a port is taken. Stop them with `docker compose -f docker-compose.targets.yml down`.

To add one as a target in whisker, use `localhost` and its port, for example `http://localhost:8000/`. An admin has to approve it.

## shop

A small application of our own, in one Go file without dependencies. It keeps no data and runs nothing that it receives: its flaws are only what a scanner sees. HTTP is on port 8000, and HTTPS on 8443 with a certificate signed by itself.

| Where | What |
|---|---|
| Every page | No security headers: `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` |
| `/` | A cookie without `HttpOnly` or `SameSite`, and a form without a CSRF token |
| `/search?q=` | Reflected cross-site scripting |
| `/items/1?sort=` | A database error when the value has a quote, as in an SQL injection |
| `/offers` | Not a flaw: only JavaScript links to it, so it takes a browser to find it |
| `/away` | Not a flaw: it redirects to another host, which a scan must not follow |
| `/logout` | Not a flaw: the tests exclude it from the scope |

`make check-zap` scans it with the real ZAP and scope-gateway, and fails if one of these is not found or if something leaves the scope.
