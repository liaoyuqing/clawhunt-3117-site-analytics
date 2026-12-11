# Quick start (S4-SITE-044)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   POSIX: source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
python scripts/gen_salt_key.py --dotenv >> .env
# edit DATABASE_URL and REDIS_URL in .env
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

`SALT_AT_REST_KEY` is the static AES-256-GCM master key that wraps the daily
visitor salts before they are written to Redis.  It is **not a salt**: the salt
is still generated once per UTC day and held only in Redis.  The application
fails at startup when the key is missing or not 32 bytes, and deleting or
rotating it makes the current day's salt unusable (visitor continuity breaks),
which is the accepted trade-off.  Keep it in the deployment secret manager;
never commit a filled `.env`.

Review without PostgreSQL or Redis:

```bash
python scripts/verify_offline.py
# OFFLINE VERIFY OK (checks=37, e2e=43)
cd site-web && npm test
```

The PostgreSQL 16 suite is additional and optional: set `TEST_DATABASE_URL` to
a dedicated database whose name contains `3117`, then run `pytest`; without it
`pytest` exits 0 and skips only the PG tests.
