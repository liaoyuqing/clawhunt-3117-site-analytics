# Quick start (S4-SITE-044)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   POSIX: source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
# edit DATABASE_URL and REDIS_URL in .env for this deployment
# the application reads the process environment, not the file by itself:
# POSIX: set -a; . ./.env; set +a    Windows: set the variables in the service
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

No new secret is required.  The daily visitor salts are encrypted with a key
derived by HKDF-SHA256 from the already required `DATABASE_URL`
(salt `site-analytics/salt-at-rest`, info `v1`).  `SALT_AT_REST_KEY` is only an
optional 32-byte override for deployments that want the Redis key material
separate from the database credential; generate one with
`python scripts/gen_salt_key.py --dotenv` and keep it outside the repository.

Rotation contract: in the default mode, rotate the database credential; an old
envelope that cannot be opened is discarded, a fresh day salt is generated,
and that request fails closed (503) without writing rows or plaintext.  In the
override mode, set the new `SALT_AT_REST_KEY` and the old one as
`SALT_AT_REST_KEY_PREVIOUS`; reads decrypt with either key and immediately
re-wrap with the new key.  Removing both overrides falls back to the derived
key, so an old override envelope cannot be opened and fails closed.  A daily
salt is never stored or logged in plaintext.

Review without PostgreSQL or Redis:

```bash
python scripts/verify_offline.py
# OFFLINE VERIFY OK (checks=39, e2e=43)
cd site-web && npm test
```

The PostgreSQL 16 suite is additional and optional: set `TEST_DATABASE_URL` to
a dedicated database whose name contains `3117`, then run `pytest`; without it
`pytest` exits 0 and skips only the PG tests.
