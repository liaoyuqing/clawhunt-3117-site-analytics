"""AC3 ordering: whitelist is a pure lookup before the CSRF origin guard."""
from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from app.api.collect import collect_events


class FakeSession:
    def __init__(self):
        self.added = []
        self.commits = 0

    def execute(self, statement, *args, **kwargs):
        return SimpleNamespace(
            scalar_one=lambda: datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        )

    def add(self, row):
        self.added.append(row)

    def commit(self):
        self.commits += 1


class ExplodingSaltStore:
    def get_or_create(self, day):
        raise AssertionError("the salt store must not be reached for a rejected event")


class FakeRequest:
    def __init__(self, origin: str):
        self.headers = {"origin": origin, "user-agent": "Example/1.0"}
        self.client = SimpleNamespace(host="192.0.2.10")


def test_whitelist_rejects_before_origin_check():
    for origin in ("https://site.example.com", "https://evil.example.com"):
        session = FakeSession()
        response = collect_events(
            FakeRequest(origin),
            {"event": "purchase", "props": {"amount": 1}},
            session=session,
            salt_store=ExplodingSaltStore(),
            x_site_id=None,
        )
        assert response.status_code == 400
        assert session.added == []
        assert session.commits == 0
