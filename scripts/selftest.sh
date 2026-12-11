#!/usr/bin/env bash
# One command for the whole suite:
#   postgres up -> alembic upgrade head -> pytest -> alembic downgrade base -> postgres down
# If TEST_DATABASE_URL is already exported the docker step is skipped and that
# PostgreSQL 16 database is used (its name must contain 3117: the fixture wipes
# the public schema).
set -eu
cd "$(dirname "$0")/.."

USED_DOCKER=0
cleanup() {
  if [ "$USED_DOCKER" = "1" ]; then
    docker compose -f docker-compose.yml down -v --remove-orphans
  fi
}
trap cleanup EXIT

if [ -n "${TEST_DATABASE_URL:-}" ]; then
  echo "[1/4] external TEST_DATABASE_URL provided; docker step skipped"
else
  docker compose -f docker-compose.yml up -d --wait postgres
  USED_DOCKER=1
  TEST_DATABASE_URL="postgresql+psycopg://postgres@127.0.0.1:55432/site_analytics_test_3117"
  export TEST_DATABASE_URL
fi

echo "[2/4] alembic upgrade head"
DATABASE_URL="$TEST_DATABASE_URL" python -m alembic upgrade head

echo "[3/4] pytest (needs PostgreSQL 16)"
python -m pytest -q

echo "[4/4] alembic downgrade base"
DATABASE_URL="$TEST_DATABASE_URL" python -m alembic downgrade base

echo "SELFTEST OK"
