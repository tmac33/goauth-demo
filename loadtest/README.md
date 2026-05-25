# Load testing

Two k6 scripts target the hot paths: login (bcrypt-bound) and refresh (DB-bound).

## Setup

```bash
make run                                   # start service + Postgres
curl localhost:8080/v1/register \
  -d '{"email":"loadtest@example.com","password":"hunter2hunter"}'
```

## Run

```bash
# constant 50 VUs for 30s on /v1/login
k6 run loadtest/login.js

# refresh-token rotation under load (20 VUs × 50 iterations)
k6 run loadtest/refresh.js

# tweak via env
VUS=200 DURATION=60s k6 run loadtest/login.js
```

## What's measured

- **`http_req_duration{name:login}` p95 / p99** — end-to-end latency on the bcrypt-dominated path.
- **`refresh_latency_ms`** — DB-bound; tests that the atomic `UPDATE ... RETURNING` consume pattern holds under concurrency.
- **`login_errors` / `refresh_errors`** rate — catches rate-limiter false positives or token-rotation races.

## Thresholds

The `login` scenario has built-in thresholds that fail the run if breached:

- `p(95) < 200ms`
- `p(99) < 500ms`
- error rate `< 1%`

Numbers are bcrypt-cost-dependent — `bcrypt.DefaultCost` is 10. At cost 12 expect p95 ~3× higher.
