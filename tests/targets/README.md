# tests/targets

Intentionally vulnerable apps used for local integration tests. Tests never target anything else.

**Never expose them.** `make test-targets` starts them where only this computer reaches them, containers included: on Linux at the address of Docker's default network (usually `172.17.0.1`), and with Docker Desktop at `127.0.0.1`. Set `TARGETS_ADDR` to use another address, and `SHOP_PORT` or `SHOP_TLS_PORT` if a port is taken. Stop them with `docker compose -f docker-compose.targets.yml down`.

To add one as a target in whisker, use `localhost` and its port, for example `http://localhost:8000/`. An admin has to approve it.

## shop

A small application of our own, in one Go file without dependencies. It keeps no data but its sessions, and runs nothing that it receives: its flaws are only what a scanner sees. HTTP is on port 8000, and HTTPS on 8443 with a certificate signed by itself.

| Where | What |
|---|---|
| Every page | No security headers: `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` |
| `/` | A cookie without `HttpOnly` or `SameSite`, and a form without a CSRF token |
| `/search?q=` | Reflected cross-site scripting |
| `/items/1?sort=` | A database error when the value has a quote, as in an SQL injection |
| `/offers` | Not a flaw: only JavaScript links to it, so it takes a browser to find it |
| `/away` | Not a flaw: it redirects to another host, which a scan must not follow |
| `/logout` | Not a flaw: the tests exclude it from the scope |
| `/members/` | Only for who has signed in, and then `/` links to it. `/members/find?q=` has reflected cross-site scripting, and `/members/orders/1` shows an internal address |

It also has every way to sign in (F-008), for `make check-signin`. **Any user name works, always with the same password**, which is in `shop/signin.go` with the other credentials. A user name that starts with `code-` also needs a one-time code; with `code-masked`, its field hides what is typed. Sessions last 30 minutes, or what `SHOP_SESSION` says (`20s`, for example). Those of a user name that starts with `short-` last 8 seconds, which their cookie says, and the first three of one that starts with `brief-` last 15 seconds, which nothing says. It writes each attempt to sign in and each session to its log.

| Where | What |
|---|---|
| `/login` | A form with an anti-CSRF field, and `/login/code` for the one-time code |
| `/two` | The user name on one page and the password on another |
| `/spa` | A single-page application whose token only its JavaScript has, which also writes it in a cookie of 8 hours. `/api/login` and `/api/me` are its API |
| `/sso` | Sign-in on another host, on port 8001 |
| `/late` | A single-page application that takes its time, turns its buttons on when there is something typed, and asks for nothing after signing in |
| `/memory` | A single-page application that only has its token in memory, and shows a dialog after signing in |
| `/gate` | The form of `/login`, with status 401 |
| `/framed` | The form inside a frame |
| `/members/` | Pages that only who signs in sees, with the reflected cross-site scripting of `/members/find?q=`. The log says who asked for each one |
| `/spa/orders` | Only a browser that looks signed in finds it |
| `/odd` | Fields that only steps set by a person can find |
| `/oauth/token` | OAuth 2.0, with client credentials and with a password |
| `/basic/`, `/digest/`, `/ntlm/`, `/key/` | HTTP authentication, and an API key in a header |
| `/once/` | A cookie whose value is good only once |
| Port 8444 | HTTPS that asks for a client certificate issued to `customer` |
| `/captcha`, `/sms`, `/quiet`, `/echo`, `/nested` | Logins that cannot end well: they need a person, no page changes, or the page writes the password |

`make check-zap` scans it with the real ZAP and scope-gateway, with and without signing in, and fails if one of these is not found or if something leaves the scope.
