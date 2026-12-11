# Windows equivalent of scripts/selftest.sh:
#   postgres up -> alembic upgrade head -> pytest -> alembic downgrade base -> postgres down
# If TEST_DATABASE_URL is already set the docker step is skipped.
# Native tools log to stderr, so failures are judged by $LASTEXITCODE, not by
# $ErrorActionPreference; every step below is checked explicitly.
$ErrorActionPreference = "Continue"
Set-Location (Join-Path $PSScriptRoot "..")

function Fail([string]$step) { throw "$step failed (exit $LASTEXITCODE)" }

$usedDocker = $false
try {
  if ($env:TEST_DATABASE_URL) {
    Write-Host "[1/4] external TEST_DATABASE_URL provided; docker step skipped"
  } else {
    docker compose -f docker-compose.yml up -d --wait postgres
    if ($LASTEXITCODE -ne 0) { Fail "docker compose up" }
    $usedDocker = $true
    $env:TEST_DATABASE_URL = "postgresql+psycopg://postgres@127.0.0.1:55432/site_analytics_test_3117"
  }
  $env:DATABASE_URL = $env:TEST_DATABASE_URL

  Write-Host "[2/4] alembic upgrade head"
  python -m alembic upgrade head
  if ($LASTEXITCODE -ne 0) { Fail "alembic upgrade" }

  Write-Host "[3/4] pytest (needs PostgreSQL 16)"
  python -m pytest -q
  if ($LASTEXITCODE -ne 0) { Fail "pytest" }

  Write-Host "[4/4] alembic downgrade base"
  python -m alembic downgrade base
  if ($LASTEXITCODE -ne 0) { Fail "alembic downgrade" }

  Write-Host "SELFTEST OK"
}
finally {
  if ($usedDocker) {
    docker compose -f docker-compose.yml down -v --remove-orphans
  }
}
