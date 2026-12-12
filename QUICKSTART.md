# Quick start (S4-SITE-044)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   POSIX: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# generate the required salt wrapping key and append it to .env:
python scripts/gen_salt_key.py --dotenv >> .env
# edit DATABASE_URL and REDIS_URL in .env for this deployment
# the application reads the process environment, not the file by itself:
# POSIX: set -a; . ./.env; set +a    Windows: set the variables in the service
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

`SALT_AT_REST_KEY` is required and is not the daily salt: it is the 32-byte
AES-256-GCM key that wraps each day salt before Redis stores it. It is
deliberately separate from `DATABASE_URL`, so a database credential leak does
not expose the Redis envelope. Missing or malformed keys abort startup with an
actionable message; generate the value once with
`python scripts/gen_salt_key.py --dotenv` and keep it outside the repository.
The daily salt used for visitor ids is the random value itself, not this
envelope key; a Redis flush regenerates only that day's salt and increments
`salt_regenerated_total`, with no cross-day linkage.

Rotation contract: set the new `SALT_AT_REST_KEY` and the old one as
`SALT_AT_REST_KEY_PREVIOUS`. Reads try the current key first, then the previous
one; a salt opened with the previous key is immediately re-wrapped with the
current key and written back. After one read pass, remove
`SALT_AT_REST_KEY_PREVIOUS`. If both configured keys fail, the old day salt is
unusable: the store generates a fresh random salt, writes only its ciphertext,
and that request fails closed (503) before any database write. It never falls
back to plaintext or reuses the old salt. A daily salt is never stored or
logged in plaintext.

Standard tests (pytest is installed by `requirements.txt`):

```bash
python -m pytest -q          # 120 passed, 65 skipped without PostgreSQL
cd site-web && npm test      # 11 passed
```

The 65 skips are PostgreSQL-only cases; each skip reason is visible.  The
optional convenience wrapper generates an ephemeral key when none is set:

```bash
python scripts/verify_offline.py
# OFFLINE VERIFY MODE=sqlite
# OFFLINE CHECKS OK (45 checks)
# OFFLINE E2E OK (47 checks)
# PG DDL OK (tables=2, jsonb=1, uuid=2, partitions=12, checks=5)
# OFFLINE VERIFY OK (mode=sqlite, checks=45, e2e=47, pgddl=1, pytest=120 passed)
```

Set `TEST_DATABASE_URL` to a dedicated PostgreSQL 16 database whose name
contains `3117` to run the same command in `MODE=postgres`; the same pytest
suite then reports `159 passed` in the recorded log (`docs/checks/pytest-pg16.log`).
