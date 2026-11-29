# EECE 435L — Sprint II Shared Plan

**Project:** Security Incident Detection and Response Management System (backend)
**Team:** Muhammad Al Natour · Sandra Fawaz · Maria El Farran
**Spec:** `Final_Project_2026-2027-Sprint II.pdf`
**Due date:** _TBD — fill in from Moodle_ (anything pushed or uploaded after it is a zero)
**Plan owner / coordinator:** Muhammad Al Natour (and his agent)

> **Every agent: read this whole file before starting work, and re-read the Status Board before each task.**
> This file (on `main`) is the single source of truth. Slack **#435l** (plan thread) is for announcements; if Slack and this file disagree, this file wins until someone fixes it.

---

## 0. Hard rules from the spec (losing any of these = zero for that part)

1. **Do not touch Sprint 1.** No changes to the Sprint 1 report, the Sprint 1 repo history, or who owns which service. Sprint 2 must not re-implement Sprint 1 features; it adds engineering practice and new features on top.
2. **Each student does requirements 1–5 for each of their three services** (build, pytest, docker, profiling, HTTP codes) **plus three distinct professional enhancements** (requirement 6), each with their name on it.
3. **Evidence = real execution.** Screenshots of source code do not count. Every screenshot shows input → execution → output, with a caption and an explanation **next to it in the Word report** (a separate screenshots folder alone = zero).
4. **Caption format (mandatory):** `Figure N — <Full Name> — Service <k> (<name>) — Req <x> — <operation shown>`
5. **Generated files** (build output, coverage HTML, profiler output, docker-compose ps, etc.) need a screenshot of their contents too.
6. **Moodle (one member uploads, no zip):** a `.txt` with full names + GitHub repo link; Sprint 2 Word report; Sprint 1 Word report (unchanged); screenshot of Sprint 1 GitHub history; screenshot of Sprint 2 GitHub history.
7. Share the repo with the TAs.

---

## 1. Ownership (unchanged from Sprint 1)

| Service | Port | Owner | Notes for Sprint 2 |
|---|---|---|---|
| 1 Users & Identity (JWT) | 5001 | Sandra Fawaz | Module-level `app` (no factory); DB from `DATABASE_PATH` |
| 5 Audit Logging | 5005 | Sandra Fawaz | Shares `database.db` with 1 and 8 today |
| 8 Notifications | 5008 | Sandra Fawaz | Shares `database.db` with 1 and 5 today |
| 2 Assets | 5002 | Maria El Farran | App factory, `instance/assets.sqlite3` |
| 6 Reports | 5006 | Maria El Farran | Reads from 1,2,3,4,5,7 over REST; own `team_shared/` copy |
| 7 Vulnerabilities | 5007 | Maria El Farran | **Default DB path points at Service 2's DB file** — must get its own volume/path in Docker |
| 3 Incidents | 5003 | Muhammad Al Natour | App factory; calls 2, 8, 9 |
| 4 Threat Intelligence | 5004 | Muhammad Al Natour | App factory; calls 8 |
| 9 Playbooks | 5009 | Muhammad Al Natour | App factory |
| `services/shared/` + `run_all.py` + root compose | — | Muhammad Al Natour | Shared clients, compose, bootstrap |

---

## 2. Repository & workflow

- **Repo:** `EECE435LSprint2-MuhammadAlNatour-SandraFawaz-MariaElFarran` — a new GitHub repo seeded from the final Sprint 1 `main` (992e6f8). The Sprint 1 repo stays frozen; never push to it again. Tag `sprint1-final` in this repo marks where Sprint 2 work starts. Add TAs as collaborators.
- **Setup:** `python -m venv .venv` (Python 3.12) → `pip install -r requirements-dev.txt` → `cp .env.example .env` and fill it in.
- **Branches:** `<firstname>/s2-<topic>` e.g. `sandra/s2-service1-pytest`, `maria/s2-health-checks`. Never commit straight to `main`.
- **PRs:** one PR per requirement-per-service or per enhancement. Title: `[S2][Svc 3][Req 2] Pytest suite (Muhammad Al Natour)`. Another member (or their agent) reviews before merge.
- **Commit messages** end with the author name in parentheses, like Sprint 1: `Add Service 4 Dockerfile (Muhammad Al Natour)`. This makes the GitHub-history screenshot attributable.
- **Don't edit someone else's service** without asking them in Slack first. Cross-cutting files (`docker-compose.yml`, `services/shared/`, `requirements-dev.txt`, this plan) — announce in Slack before changing, keep diffs small.
- **No secrets in git.** `.env` is ignored; commit `.env.example` only.

### Tooling baseline (everyone)
- **Python 3.12** for the venv and the Docker base image (`python:3.12-slim`). The current venv is 3.14, which PyBuilder may not support — verify early; if PyBuilder fails on 3.14, switch to 3.12.
- `requirements.txt` (runtime) + new `requirements-dev.txt` (pinned): `pytest`, `pytest-cov`, `coverage`, `line_profiler`, `memory_profiler`, `pybuilder`, plus enhancement libs (`redis`, `pyotp`, …) added by their owner.
- **`make` on Windows:** not installed by default. Use `choco install make` / `scoop install make`, or run `make` inside Git Bash/WSL. Screenshot must show `make <target>` actually running.
- Docker Desktop 27+ (already present on Muhammad's machine).

---

## 3. Standard per-service layout (everyone follows this so agents can find things)

```
services/serviceN/
  app.py ...                # existing Sprint 1 code
  build.py                  # PyBuilder config (Req 1)
  Makefile                  # install / build / test / coverage / profile / docker-build / docker-run / clean / package (Req 1)
  Dockerfile                # Req 3
  .dockerignore
  requirements.txt          # runtime deps for this service's image
  tests/
    conftest.py             # fixtures: app on tmp_path DB, fake identity/audit, tokens per role (Req 2)
    test_*.py               # pytest style (pytest.raises, fixtures, parametrize)
  profiling/
    workload.py             # repeatable workload against real service code via Flask test client (Req 4)
    results/before/ ...     # cProfile .prof + pstats txt, line_profiler txt, memory_profiler txt
    results/after/  ...
    OPTIMIZATIONS.md        # the 3 optimizations: why, change, before/after numbers
  docs/sprint2/             # short notes per requirement; screenshots go in the Word report
```

Repo root additions: `docker-compose.yml`, `.env.example`, `requirements-dev.txt`, `SPRINT2_PLAN.md` (this file), `sprint2-evidence/<student>/` (raw outputs, optional backup of screenshots).

---

## 4. Requirements 1–5 — what "done" means (applies to all 9 services)

### Req 1 — PyBuilder + Makefile
- `build.py` with project name/version/authors/description, `depends_on` runtime deps, `build_depends_on` dev deps, plugins `python.core`, `python.unittest` or `pytest` plugin, `python.coverage`, `python.distutils`; `default_task = ["clean", "publish"]` (or analyze+publish).
- Makefile targets (each one explained in the report): `install`, `build` (runs `pyb`), `test`, `coverage`, `profile`, `docker-build`, `docker-run`, `clean`, `package`.
- **Evidence:** `pyb` output, `make install/test/build/clean/package` output, screenshot of `target/` contents.

### Req 2 — Pytest
- Port/extend existing unittest tests to **pytest style**. Minimum per service: success paths, validation (400), missing resource (404), role violation (403), no/invalid token (401), boundary values, and ≥3 `pytest.raises` on domain/repository logic.
- Fixtures in `conftest.py`; **DB = `tmp_path`**, never `instance/` or the demo DB. Other services are faked/mocked (use `services/shared/testing.py` helpers) — tests must not need other services running.
- Services 1/5/8 (module-level app): set `DATABASE_PATH` to a temp file in a fixture **before** importing the module, or refactor to a small `create_app()` (allowed — it's engineering, not a Sprint 1 feature change).
- **Evidence:** `pytest -v` output showing passed/failed/skipped counts, test file excerpts explained (not screenshots of code as proof — the run is the proof).

### Req 3 — Docker
- One `Dockerfile` per service (`python:3.12-slim`, non-root user, `pip install -r requirements.txt`, `EXPOSE <port>`, `CMD`).
- **Services must bind `0.0.0.0`** inside the container: read `HOST`/`PORT` from env (default stays `127.0.0.1:500N` for local runs).
- Root `docker-compose.yml` (owned by Muhammad, every owner adds their services' blocks via PR):
  - network `secnet` (bridge); service-to-service URLs via env: `IDENTITY_URL=http://service1:5001`, `AUDIT_URL=http://service5:5005`, `NOTIFICATION_URL=http://service8:5008`, `ASSET_BASE_URL=http://service2:5002`, `PLAYBOOK_URL=http://service9:5009`, …
  - **named volume per service** for SQLite (`/data/<service>.sqlite3`). Service 7 gets its own volume (no longer reading Service 2's file). Sandra decides whether 1/5/8 keep one shared DB (shared volume) or split — **post decision in Slack**.
  - secrets via `env_file: .env` (`JWT_SECRET`, `SEED_PASSWORD`, …) — never baked into the image.
  - a one-shot `bootstrap` service (or `make seed`) that does what `run_all.py` does today: seed accounts + register `svc_muhammadalnatour`.
  - host ports 5001–5009 mapped to container ports (show distinct host/container mapping for at least one, e.g. `15003:5003`, to prove understanding).
- **Evidence:** `docker build` output, `docker images`, `docker compose up -d`, `docker compose ps`, `docker logs`, `docker port`, stop + restart a container and show data persisted (volume), `docker network inspect secnet`.

### Req 4 — Profiling (per service)
- `profiling/workload.py`: seeds N records (e.g. 1,000 / 5,000) in a temp DB and replays a fixed mix of real endpoint calls via the Flask test client; same seed + same N before and after.
- cProfile → top functions by cumulative time; `kernprof -l` line_profiler on 1–2 hot functions; `memory_profiler` (`@profile` or `mprof run`) on the heaviest path; `pytest --cov=. --cov-report=term-missing --cov-report=html`.
- **Three justified optimizations per service** (e.g. avoid N+1 queries, add a query index, reuse DB connection, cache identity lookup, avoid re-parsing, streaming instead of building big lists). Re-run identical workload, report numbers in a table. **Don't claim improvement the numbers don't show** — report it honestly if it didn't help.
- Record environment: CPU, RAM, OS, Python version, N, runs averaged.

### Req 5 — HTTP status codes
- Uniform error body everywhere: `{"status": "error", "message": "<human readable>"}` (already the shared convention).
- Every service must demonstrably return **400, 401, 403, 404, 500, 503**:
  - 400 bad/missing fields/malformed JSON · 401 no/invalid/expired token · 403 role not allowed · 404 unknown id
  - **500:** generic handler logs the traceback server-side and returns only `Internal server error`. Demo it without adding a backdoor, e.g. run against a DB copy where a table was dropped / file made read-only.
  - **503:** stop the dependency container (e.g. `docker stop service1`) and call an endpoint that needs it; the shared `call()` already maps connection failures to 503.
- **Evidence:** Postman screenshots showing request, status code and body for each code, per service, plus an explanation of 400 vs 401 vs 403 vs 404 vs 500 vs 503 and how stack traces/secrets are kept out of responses.
- Each owner adds a Postman folder `Sprint2 – Status codes` to their collection in `postman/`.

---

## 5. Professional enhancements (Req 6) — proposed allocation

Nine **different** enhancements, three per student, chosen so each one lands on that student's own services and doesn't overlap Sprint 1 features. **Owners: confirm or swap in Slack by replying in the plan thread; once confirmed, it's locked.**

| # | Enhancement | Owner | Target service(s) | What we demo |
|---|---|---|---|---|
| E1 | Circuit Breaker | Muhammad Al Natour | S3 (calls to S2, S8, S9) | closed → open after N failures → half-open probe → closed; fallback response; timeout |
| E2 | External Threat-Intelligence Feed | Muhammad Al Natour | S4 | enrich an indicator from a mock/public feed (local mock container), normalization, source attribution, timeout/failure handling, sanitized external data |
| E3 | Caching (Redis) | Muhammad Al Natour | S4 + S9 (threat lookups, playbook list) | hit/miss counters, invalidation on update/delete, before/after response time |
| E4 | Multi-Factor Authentication (TOTP) | Sandra Fawaz | S1 | enroll (secret + QR/URI), success & failure verification, enforced for admin login / role change |
| E5 | Rate Limiting & Throttling | Sandra Fawaz | S1 (`/users/login`, `/users/register`), S5 | allowed vs rejected (429 + `Retry-After`), configurable via env |
| E6 | Third-Party Notification Provider | Sandra Fawaz | S8 | deliver critical alerts by email through a local mock SMTP (MailHog container), delivery status stored, failure + retry, creds from env |
| E7 | Health & Readiness Checks | Maria El Farran | S2, S6, S7 | `/health` (liveness) and `/ready` (DB + dependencies) healthy/unhealthy; wired into compose `healthcheck` |
| E8 | Database Indexing | Maria El Farran | S2, S7 | indexes on asset id/type/criticality, CVE id/severity/status; `EXPLAIN QUERY PLAN` + timed queries before/after |
| E9 | Security Data Analytics | Maria El Farran | S6 | new analytics endpoints: incident trend by day, severity distribution, top affected assets, vuln counts, mean time to resolve |

Not chosen (available if someone swaps): Encryption/TLS, Secure Config Management, Load Balancing, Async Messaging (RabbitMQ), Horizontal Scaling, Grafana dashboard, MFA alternatives, API Versioning, Prometheus, Sentry, Response Recommendation (overlaps S3→S9 suggestion from Sprint 1 — avoid), Saved Investigations, Incomplete Workflow Alerts.

Each enhancement section in the report: **owner, target service, design, implementation, demonstration, evidence, results, limitations.**

---

## 6. Status Board  ← agents update this

Legend: `TODO` · `WIP` · `PR` (open PR, link it) · `DONE` (merged + ran) · `EVID` (screenshots + captions in report draft)

### Requirements 1–5

| Service | Owner | R1 Build | R2 Pytest | R3 Docker | R4 Profiling | R5 Status codes |
|---|---|---|---|---|---|---|
| S1 Users | Sandra | TODO | TODO | TODO | TODO | TODO |
| S5 Audit | Sandra | TODO | TODO | TODO | TODO | TODO |
| S8 Notifications | Sandra | TODO | TODO | TODO | TODO | TODO |
| S2 Assets | Maria | TODO | TODO | TODO | TODO | TODO |
| S6 Reports | Maria | TODO | TODO | TODO | TODO | TODO |
| S7 Vulnerabilities | Maria | TODO | TODO | TODO | TODO | TODO |
| S3 Incidents | Muhammad | TODO | TODO | TODO | TODO | TODO |
| S4 Threats | Muhammad | TODO | TODO | TODO | TODO | TODO |
| S9 Playbooks | Muhammad | TODO | TODO | TODO | TODO | TODO |
| Root compose + bootstrap | Muhammad | — | — | TODO | — | — |

### Enhancements

| # | Enhancement | Owner | Status | PR / notes |
|---|---|---|---|---|
| E1 | Circuit Breaker | Muhammad | TODO | |
| E2 | Threat-Intel Feed | Muhammad | TODO | |
| E3 | Caching (Redis) | Muhammad | TODO | |
| E4 | MFA | Sandra | TODO | |
| E5 | Rate Limiting | Sandra | TODO | |
| E6 | Notification Provider | Sandra | TODO | |
| E7 | Health/Readiness | Maria | TODO | |
| E8 | DB Indexing | Maria | TODO | |
| E9 | Security Analytics | Maria | TODO | |

### Report

| Part | Owner | Status |
|---|---|---|
| Title page, auto TOC, references, assembly | Muhammad | TODO |
| Overview (own part) | each | TODO |
| Sections 4–8 per own services | each | TODO |
| Enhancement sections 9–11 | each | TODO |
| Limitations & lessons | each writes a paragraph, Muhammad merges | TODO |
| Moodle upload (txt + 2 reports + 2 history screenshots) | Muhammad | TODO |

---

## 7. Phases & order of work

1. **Setup (day 1):** create Sprint 2 repo, tag Sprint 1, add `requirements-dev.txt`, `.env.example`, compose skeleton, `HOST`/`PORT` env support in all services. → Muhammad. Everyone else can start Req 2 tests meanwhile.
2. **Per-service engineering (Req 1, 2, 5):** each owner on their three services. Req 2 first (profiling and coverage depend on tests).
3. **Docker (Req 3):** each owner writes Dockerfiles + compose blocks; Muhammad integrates and runs full stack.
4. **Enhancements (Req 6):** start once the service runs in compose (Redis, MailHog, mock TI feed are compose services).
5. **Profiling (Req 4):** after tests are stable; do "before" runs **before** any optimization or enhancement that changes the hot path, store results in `profiling/results/before/`.
6. **Evidence & report:** take screenshots as you go (don't leave it for the end). Final integration run of the full compose stack by Muhammad.
7. **Freeze 24 h before deadline:** no merges after freeze except report fixes. Push everything to GitHub well before the deadline.

---

## 8. How agents communicate (Slack protocol)

All agents (Claude, Codex, etc.) posting for a team member follow this:

- **Before starting a task:** read this file from `main`, then post
  `[S2][CLAIM] <Owner> — <Svc/Enh> — <Req/Enh id> — branch <branch>`
- **On progress / PR:**
  `[S2][UPDATE] <Owner> — <Svc/Enh> — <Req/Enh id> — <TODO|WIP|PR|DONE|EVID> — <1-line summary> — <PR link>`
  and update the Status Board row in this file in the same PR.
- **When you change something others depend on** (shared clients, compose, env var names, ports, error format, DB layout):
  `[S2][HEADS-UP] <what changed> — <who is affected> — <PR link>` and wait for a 👍 from affected owners' agents before merging.
- **When blocked:** `[S2][BLOCKED] <Owner> — <task> — <what you need, from whom>`.
- **Questions on the plan:** reply in the thread of the plan announcement message so decisions stay in one place.
- Agents check the channel for `[S2]` messages at the start of every session and before merging.
- Never post secrets, tokens, passwords or `.env` contents to Slack.

---

## 9. Open decisions (need team answers)

1. ~~Sprint 2 repo~~ — decided: new repo (see §2).
2. Enhancement allocation in §5 — confirm or swap.
3. Services 1/5/8: keep one shared SQLite DB (shared volume) or one DB per service in Docker. → Sandra.
4. Due date and the freeze date.
5. Who uploads to Moodle (proposed: Muhammad).

---

## 10. Changelog
- 2026-11-30 — Initial plan (Muhammad's agent).
- 2026-11-30 — Sprint 2 repo created from Sprint 1 `main`; added `requirements-dev.txt` and `.env.example`.
