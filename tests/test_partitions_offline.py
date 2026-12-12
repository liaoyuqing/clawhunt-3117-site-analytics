"""Pure partition/purge decisions; no PostgreSQL required."""
from __future__ import annotations

from datetime import datetime, timezone

from app.services.partitions import decide_purge_action, plan_partitions
from app.tasks.purge_old_events import plan_partitions as task_plan_partitions

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
CUTOFF = datetime(2026, 6, 14, tzinfo=timezone.utc)
PARTITIONS = [
    ("site_analytics_event_202505", "FOR VALUES FROM ('2025-05-01') TO ('2025-06-01')"),
    ("site_analytics_event_202607", "FOR VALUES FROM ('2026-07-01') TO ('2026-08-01')"),
    ("site_analytics_event", None),
]


def test_plan_partitions_monthly_for_next_quarter():
    assert plan_partitions(NOW) == [
        "site_analytics_event_202612",
        "site_analytics_event_202701",
        "site_analytics_event_202702",
    ]


def test_plan_partitions_without_existing():
    assert plan_partitions(NOW, existing={"site_analytics_event_202612"}) == [
        "site_analytics_event_202701",
        "site_analytics_event_202702",
    ]


def test_decide_purge_drop_whole():
    action = decide_purge_action(PARTITIONS, CUTOFF)
    assert action["drop"] == ["site_analytics_event_202505"]


def test_decide_purge_trim_boundary():
    action = decide_purge_action(PARTITIONS, CUTOFF)
    assert "site_analytics_event" in action["trim"]


def test_decide_purge_keep_recent():
    action = decide_purge_action(PARTITIONS, CUTOFF)
    assert "site_analytics_event_202607" in action["keep"]


def test_decide_purge_idempotent():
    first = decide_purge_action(PARTITIONS, CUTOFF)
    remaining = [(name, bound) for name, bound in PARTITIONS if name not in first["drop"]]
    assert decide_purge_action(remaining, CUTOFF)["drop"] == []


def test_parity_planner_golden_cases():
    cases = [
        (PARTITIONS, CUTOFF),
        (PARTITIONS[1:], CUTOFF),
        ([("site_analytics_event_202505", "FOR VALUES FROM ('2025-05-01') TO ('2025-06-01')")], CUTOFF),
    ]
    for partitions, cutoff in cases:
        task_plan = task_plan_partitions(partitions, cutoff)
        service_plan = decide_purge_action(partitions, cutoff)
        assert task_plan["drop"] == service_plan["drop"]
        assert set(task_plan["trim"]) == set(service_plan["trim"] + service_plan["keep"])
